"""Idle-time read-only Proactive Scout worker proposing bounded next tasks."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import shutil
import subprocess
import time
from typing import Any, Callable, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra import autofix_worker
from dev_infra.autofix_worker import (
    AUTO_DESIGN,
    AUTO_IN_PROGRESS,
    AUTO_PR_OPENED,
    AUTO_READY,
    AUTO_SCOUT,
    TYPE_FEATURE,
    SafetyViolation,
    _extract_pr_number,
    _in_quiet_window,
    _invoke_phase,
    validate_diff_guardrails,
)
from dev_infra.commit_safety import scan_content
from dev_infra.config import ProjectConfig, load_project_config
from dev_infra.fs import LockBusy, atomic_private_json, exclusive_lock, is_lock_held, private_directory, read_private
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin


def _now_utc(now: Optional[datetime] = None) -> datetime:
    return now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)


def _today_str(tz_name: str, *, now: Optional[datetime] = None) -> str:
    return _now_utc(now).astimezone(ZoneInfo(tz_name)).strftime("%Y-%m-%d")


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/scout"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "scout.lock"


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, _, status_path, _ = state_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def _read_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"last_run_ts": 0.0, "created_dates": []}
    try:
        data = json.loads(read_private(state_path))
        if isinstance(data, dict):
            data.setdefault("last_run_ts", 0.0)
            data.setdefault("created_dates", [])
            return data
    except (OSError, ValueError):
        pass
    return {"last_run_ts": 0.0, "created_dates": []}


def _read_doc(repo: Path, relpath: str, *, max_chars: int = 4000) -> str:
    full = repo / relpath
    if not full.is_file():
        return ""
    try:
        return full.read_text(encoding="utf-8", errors="replace")[:max_chars]
    except OSError:
        return ""


def _prune_dates(dates: Sequence[str], *, tz_name: str, now: Optional[datetime] = None) -> list[str]:
    cutoff = (_now_utc(now).astimezone(ZoneInfo(tz_name)) - timedelta(days=30)).strftime("%Y-%m-%d")
    return [d for d in dates if isinstance(d, str) and d >= cutoff]


def _labels_for_proposal(item: dict[str, Any], body: str) -> list[str]:
    risk = str(item.get("risk") or "medium").strip().lower()
    kind = str(item.get("kind") or "fix").strip().lower()
    labels = [AUTO_SCOUT]
    if risk == "high":
        labels.extend(["risk:high", AUTO_DESIGN])
    elif kind == "feature":
        labels.append(TYPE_FEATURE)
        labels.append("risk:low" if risk == "low" else "risk:medium")
        labels.append(AUTO_READY if "acceptance criteria" in body.lower() else AUTO_DESIGN)
    else:
        labels.append("risk:low" if risk == "low" else "risk:medium")
        labels.append(AUTO_READY)
    return labels


def run_once(
    repo: Path,
    *,
    dry_run: bool = False,
    force: bool = False,
    now: Optional[datetime] = None,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run one read-only proactive scout pass to file bounded next tasks when backlog is idle."""
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    current_dt = _now_utc(now)
    now_ts = current_dt.timestamp()

    if not cfg.autofix.scout_enabled and not force:
        status = {"project": cfg.project, "state": "disabled", "reason": "scout_disabled", "ts": current_dt.isoformat()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    if _in_quiet_window(cfg.autofix.backup_quiet_start, cfg.autofix.backup_quiet_end, cfg.autofix.timezone, now=current_dt):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_quiet_window", "ts": current_dt.isoformat()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    backup_lock = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    if is_lock_held(backup_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_in_progress", "ts": current_dt.isoformat()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    disk = shutil.disk_usage(cfg.paths.data_root)
    if disk.free < cfg.autofix.min_free_gib * (1024 ** 3):
        status = {"project": cfg.project, "state": "deferred", "reason": "low_disk_space", "ts": current_dt.isoformat()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            cooldown = cfg.autofix.scout_interval_hours * 3600
            last_run = float(state.get("last_run_ts") or 0.0)
            if not force and last_run > 0 and (now_ts - last_run) < cooldown:
                status = {"project": cfg.project, "state": "deferred", "reason": "cooldown", "ts": current_dt.isoformat()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            today = _today_str(cfg.autofix.timezone, now=current_dt)
            created_dates = _prune_dates(state.get("created_dates") or [], tz_name=cfg.autofix.timezone, now=current_dt)
            today_count = sum(1 for d in created_dates if d == today)
            remaining_daily = int(cfg.autofix.scout_max_issues_per_day) - today_count
            if remaining_daily <= 0:
                status = {"project": cfg.project, "state": "deferred", "reason": "daily_cap_reached", "ts": current_dt.isoformat()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            gh = resolve_gh_bin(gh_bin)
            issues_proc = runner(
                [gh, "issue", "list", "--repo", cfg.repo, "--state", "all", "--limit", "100", "--json", "number,title,state,labels"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            all_issues = json.loads(issues_proc.stdout or "[]")
            active_labels = {AUTO_READY, AUTO_DESIGN, AUTO_IN_PROGRESS, AUTO_PR_OPENED}
            open_active = 0
            existing_titles: set[str] = set()
            for item in all_issues:
                if not isinstance(item, dict):
                    continue
                t = str(item.get("title") or "").strip().lower()
                if t:
                    existing_titles.add(t)
                if str(item.get("state") or "").upper() == "OPEN":
                    lbls = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (item.get("labels") or [])}
                    if lbls & active_labels:
                        open_active += 1

            if not force and open_active >= int(cfg.autofix.scout_max_open_issues):
                status = {
                    "project": cfg.project,
                    "state": "deferred",
                    "reason": "backlog_not_idle",
                    "open_active": open_active,
                    "ts": current_dt.isoformat(),
                }
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run",
                    "remaining_daily_budget": remaining_daily,
                    "open_active": open_active,
                }

            cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
            wt = cfg.paths.worktree_root / f"scout-{int(time.time())}"
            if wt.exists():
                runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            fetch_proc = runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            target_ref = base_ref if fetch_proc.returncode == 0 else "HEAD"
            add_proc = runner(["git", "worktree", "add", "--detach", str(wt), target_ref], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            if add_proc.returncode != 0:
                target_ref = "HEAD"
                runner(["git", "worktree", "add", "--detach", str(wt), target_ref], cwd=cfg.repo_root, check=True, capture_output=True, text=True)

            created_issues: list[int] = []
            try:
                prd = _read_doc(wt, "docs/PRD.md")
                roadmap = _read_doc(wt, cfg.roadmap.path)
                decisions = _read_doc(wt, "docs/DECISIONS.md")
                log_proc = runner(["git", "log", "-n", "10", "--oneline"], cwd=wt, check=False, capture_output=True, text=True)
                recent_log = (log_proc.stdout or "").strip()
                existing_list = sorted(existing_titles)[:40]
                cap = min(remaining_daily, 2)
                prompt = (
                    f"[Project {cfg.project} | scout]\n\n"
                    "Strictly read-only proactive engineering scout. Do NOT edit any files.\n"
                    f"Inspect docs, tests, and codebase to propose up to {cap} bounded next tasks that are not already tracked.\n"
                    "Return JSON {proposals:[{title,body,kind:'fix'|'feature',risk:'low'|'medium'|'high'}],summary}.\n\n"
                    f"Existing issue titles: {json.dumps(existing_list)}\n\n"
                    f"Recent commits:\n{recent_log}\n\n"
                    f"PRD:\n{prd}\n\n"
                    f"Roadmap:\n{roadmap}\n\n"
                    f"Decisions:\n{decisions}"
                )
                scout_out = _invoke_phase(wt, cfg, "scout", prompt, agy_bin=agy_bin, runner=runner)
                validate_diff_guardrails(wt, cfg, base_ref=target_ref, phase="design", runner=runner)

                use_decisions = decisions_fn is not None or (cfg.decisions.enabled and cfg.decisions.enable_scout_filter)
                flt_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None
                if use_decisions:
                    from dev_infra import decisions

                    flt_fn = decisions_fn or decisions.evaluate_scout_proposal

                proposals = [p for p in (scout_out.get("proposals") or []) if isinstance(p, dict)][:cap]
                for item in proposals:
                    title = str(item.get("title") or "").strip()
                    body = str(item.get("body") or "").strip()
                    if not title or title.lower() in existing_titles:
                        continue
                    if scan_content("<content>", f"{title}\n{body}".encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        continue
                    if flt_fn is not None:
                        verdict = flt_fn(cfg, proposal=item, existing_titles=existing_list, prd_text=prd)
                        if isinstance(verdict, dict):
                            if not verdict.get("keep", True):
                                continue
                            if verdict.get("upgrade_risk_high"):
                                item = {**item, "risk": "high"}
                    labels = _labels_for_proposal(item, body)
                    cmd = [gh, "issue", "create", "--repo", cfg.repo, "--title", title, "--body", body or title]
                    for lbl in labels:
                        cmd.extend(["--label", lbl])
                    proc = runner(cmd, cwd=wt, check=True, capture_output=True, text=True)
                    num = _extract_pr_number(proc.stdout or "")
                    if num:
                        created_issues.append(num)
                    existing_titles.add(title.lower())
                    created_dates.append(today)
            finally:
                if wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

            state["last_run_ts"] = now_ts
            state["created_dates"] = created_dates
            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            status = {
                "project": cfg.project,
                "state": "filed" if created_issues else "idle",
                "created_issues": created_issues,
                "ts": current_dt.isoformat(),
            }
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            if created_issues:
                send_ops_notification(
                    f"Proactive scout filed {len(created_issues)} issue(s): {', '.join(f'#{n}' for n in created_issues)}.",
                    project=cfg.project,
                    source="scout",
                    severity="info",
                    runner=runner,
                )
            return status
    except SafetyViolation:
        raise
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": current_dt.isoformat()}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Idle-time read-only Proactive Scout worker.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--force", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = state_paths(cfg)
        atomic_private_json(state_path, {"last_run_ts": 0.0, "created_dates": []}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0

    result = run_once(repo, dry_run=args.dry_run, force=args.force)
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("failed",) else 1
