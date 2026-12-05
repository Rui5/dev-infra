"""Config-driven bounded TDD auto-fix and mini-design worker for GitHub Issues."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra.commit_safety import scan_content, scan_repository
from dev_infra.config import ProjectConfig, load_project_config, matches_any_path
from dev_infra.fs import (
    LockBusy,
    atomic_private_json,
    exclusive_lock,
    is_lock_held,
    private_directory,
    read_private,
    secure_service_log,
    write_exec_wrapper,
    write_launch_agent_plist,
)
from dev_infra.land_branch import run_verify
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin

AUTO_READY = "auto:ready"
AUTO_DESIGN = "auto:design"
AUTO_IN_PROGRESS = "auto:in-progress"
AUTO_PR_OPENED = "auto:pr-opened"
AUTO_DESIGN_POSTED = "auto:design-posted"
AUTO_NEEDS_HUMAN = "auto:needs-human"


class SafetyViolation(ValueError):
    """Raised when autofix diff or outgoing content violates guardrails."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _in_quiet_window(start_hhmm: str, end_hhmm: str, tz_name: str, *, now: Optional[datetime] = None) -> bool:
    current = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo(tz_name))
    cur_min = current.hour * 60 + current.minute
    sh, sm = (int(x) for x in start_hhmm.split(":"))
    eh, em = (int(x) for x in end_hhmm.split(":"))
    s_min = sh * 60 + sm
    e_min = eh * 60 + em
    if s_min <= e_min:
        return s_min <= cur_min < e_min
    return cur_min >= s_min or cur_min < e_min


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/autofix"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "autofix.lock"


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
        return {"consecutive_failures": 0, "paused": False}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {"consecutive_failures": 0, "paused": False}
    except (OSError, ValueError):
        return {"consecutive_failures": 0, "paused": False}


def hash_files(repo: Path, relpaths: Sequence[str]) -> dict[str, str]:
    """Compute SHA-256 digests for Red-phase test files to enforce immutability during Green."""
    digests: dict[str, str] = {}
    for rel in sorted(set(relpaths)):
        full = repo / rel
        if not full.is_file():
            raise SafetyViolation(f"Frozen test file missing: {rel}")
        digests[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
    return digests


def verify_frozen_hashes(repo: Path, expected: dict[str, str]) -> None:
    """Fail closed if any Phase 1 Red test file was altered or removed during Phase 2 Green."""
    for rel, digest in expected.items():
        full = repo / rel
        if not full.is_file():
            raise SafetyViolation(f"red_test_modified: {rel} was removed")
        actual = hashlib.sha256(full.read_bytes()).hexdigest()
        if actual != digest:
            raise SafetyViolation(f"red_test_modified: {rel} hash changed during green phase")


def select_eligible_issue(
    issues: Sequence[dict[str, Any]],
    cfg: ProjectConfig,
    *,
    design_only: bool = False,
    issue_override: Optional[int] = None,
) -> Optional[tuple[dict[str, Any], str]]:
    """Select one eligible issue authored by an allowed author with auto:ready or auto:design."""
    allowed = set(cfg.allowed_authors)
    candidates: list[tuple[int, dict[str, Any], str]] = []
    for item in issues:
        if str(item.get("state", "")).upper() != "OPEN":
            continue
        num = int(item.get("number", 0))
        if issue_override is not None and num != issue_override:
            continue
        author = (item.get("author") or {}).get("login") if isinstance(item.get("author"), dict) else item.get("author")
        if allowed and author not in allowed:
            continue
        raw_labels = item.get("labels") or []
        labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in raw_labels}
        if labels & {AUTO_IN_PROGRESS, AUTO_PR_OPENED, AUTO_DESIGN_POSTED, AUTO_NEEDS_HUMAN}:
            continue
        is_high_risk = "risk:high" in labels
        if AUTO_DESIGN in labels:
            candidates.append((num, item, "design"))
        elif not design_only and AUTO_READY in labels and not is_high_risk:
            candidates.append((num, item, "fix"))
    if not candidates:
        return None
    candidates.sort(key=lambda tup: tup[0])
    _, chosen, mode = candidates[0]
    return chosen, mode


def build_agy_command(
    cfg: ProjectConfig,
    phase: str,
    prompt: str,
    *,
    agy_bin: str = "agy",
) -> list[str]:
    """Construct a strictly sandboxed Antigravity CLI invocation for a worker phase."""
    settings = json.dumps(
        {
            "toolPermission": "proceed-in-sandbox",
            "enableTerminalSandbox": True,
            "allowNonWorkspaceAccess": False,
        },
        separators=(",", ":"),
    )
    cmd = [agy_bin, "--sandbox", "--settings", settings, "--disable-slash-commands"]
    if cfg.autofix.agy_project:
        cmd.extend(["--project", cfg.autofix.agy_project])
    model = cfg.autofix.phase_models.get(phase)
    if model:
        cmd.extend(["--model", model])
    effort = cfg.autofix.phase_efforts.get(phase)
    if effort:
        cmd.extend(["--effort", effort])
    cmd.append(f"-p={prompt}")
    return cmd


def validate_diff_guardrails(
    repo: Path,
    cfg: ProjectConfig,
    *,
    base_ref: str,
    phase: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Enforce Red test-only scope, Tier-1 protected paths, LOC cap, and commit safety."""
    names_proc = runner(
        ["git", "diff", "--name-only", base_ref],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    untracked_proc = runner(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    changed = sorted(
        {
            line.strip()
            for line in (names_proc.stdout + "\n" + untracked_proc.stdout).splitlines()
            if line.strip()
        }
    )

    if phase == "design" and changed:
        raise SafetyViolation(f"design_modified_repo: {changed}")

    test_prefixes = cfg.autofix.test_path_prefixes
    if phase == "red":
        non_test = [p for p in changed if not matches_any_path(p, test_prefixes)]
        if non_test:
            raise SafetyViolation(f"red_modified_non_test_paths: {non_test}")

    high_risk_hits = [p for p in changed if matches_any_path(p, cfg.high_risk_paths)]
    if high_risk_hits:
        raise SafetyViolation(f"high_risk_path_touched: {high_risk_hits}")

    numstat_proc = runner(
        ["git", "diff", "--numstat", base_ref],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    non_test_loc = 0
    for line in numstat_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        add_s, del_s, rel = parts[0], parts[1], parts[2]
        if matches_any_path(rel, test_prefixes):
            continue
        if add_s.isdigit():
            non_test_loc += int(add_s)
        if del_s.isdigit():
            non_test_loc += int(del_s)

    if non_test_loc > cfg.autofix.max_non_test_loc:
        raise SafetyViolation(
            f"loc_limit_exceeded: {non_test_loc} > {cfg.autofix.max_non_test_loc}"
        )

    findings = scan_repository(repo, mode="worktree", cfg=cfg)
    if findings:
        raise SafetyViolation(
            "commit_safety_failed: " + "; ".join(f"{f.path} [{f.rule}]" for f in findings[:5])
        )

    return {
        "changed_files": changed,
        "non_test_loc": non_test_loc,
        "behavioral_touched": any(matches_any_path(p, cfg.autofix.behavioral_paths) for p in changed),
    }


def _sanitized_agy_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    return env


def _invoke_phase(
    work_dir: Path,
    cfg: ProjectConfig,
    phase: str,
    prompt: str,
    *,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    cmd = build_agy_command(cfg, phase, prompt, agy_bin=agy_bin)
    timeout = cfg.autofix.phase_timeouts_seconds.get(phase, 600)
    proc = runner(
        cmd,
        cwd=work_dir,
        check=False,
        capture_output=True,
        text=True,
        env=_sanitized_agy_env(),
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise ValueError(f"phase_{phase}_failed: exit {proc.returncode}: {(proc.stderr or proc.stdout).strip()[-400:]}")
    raw = (proc.stdout or "").strip()
    if not raw:
        raise ValueError(f"empty_agent_output in phase {phase}")
    # Extract trailing JSON object if the agent emitted prose around it.
    start = raw.find("{")
    end = raw.rfind("}")
    if start < 0 or end <= start:
        raise ValueError(f"invalid_json in phase {phase}")
    return json.loads(raw[start : end + 1])


def _prepare_worker_dir(
    cfg: ProjectConfig,
    issue_num: int,
    mode: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[Path, bool]:
    base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
    if cfg.paths.worker_checkout is not None and (cfg.paths.worker_checkout / ".git").exists():
        worker = cfg.paths.worker_checkout
        runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "checkout", "--detach", base_ref], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "reset", "--hard", base_ref], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "clean", "-fdx"], cwd=worker, check=True, capture_output=True, text=True)
        return worker, False

    cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
    wt = cfg.paths.worktree_root / f"autofix-{mode}-{issue_num}"
    if wt.exists():
        runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
    runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
    runner(
        ["git", "worktree", "add", "--detach", str(wt), base_ref],
        cwd=cfg.repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return wt, True


def run_once(
    repo: Path,
    *,
    dry_run: bool = False,
    design_only: bool = False,
    issue_override: Optional[int] = None,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Execute one bounded autofix/design cycle."""
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    if _in_quiet_window(cfg.autofix.backup_quiet_start, cfg.autofix.backup_quiet_end, cfg.autofix.timezone):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_quiet_window", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    backup_lock = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    if is_lock_held(backup_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_in_progress", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    disk = shutil.disk_usage(cfg.paths.data_root)
    if disk.free < cfg.autofix.min_free_gib * (1024 ** 3):
        status = {"project": cfg.project, "state": "deferred", "reason": "low_disk_space", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            if state.get("paused"):
                status = {"project": cfg.project, "state": "paused", "reason": "circuit_breaker", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            gh = resolve_gh_bin(gh_bin)
            open_prs_proc = runner(
                [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number,headRefName"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            open_auto_prs = [
                p for p in json.loads(open_prs_proc.stdout or "[]")
                if str(p.get("headRefName", "")).startswith("autofix/")
            ]
            if not design_only and len(open_auto_prs) >= cfg.autofix.max_open_auto_prs:
                status = {"project": cfg.project, "state": "deferred", "reason": "wip_cap_reached", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            issues_proc = runner(
                [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--limit", "100", "--json", "number,title,body,author,labels,state"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            issues = json.loads(issues_proc.stdout or "[]")
            selected = select_eligible_issue(issues, cfg, design_only=design_only, issue_override=issue_override)
            if selected is None:
                status = {"project": cfg.project, "state": "idle", "reason": "no_eligible_issues", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            issue, mode = selected
            issue_num = int(issue["number"])
            issue_title = str(issue.get("title") or "")
            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run",
                    "selected_issue": issue_num,
                    "title": issue_title,
                    "mode": mode,
                }

            work_dir, ephemeral = _prepare_worker_dir(cfg, issue_num, mode, runner=runner)
            base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            try:
                if mode == "design":
                    prompt = (
                        f"[Issue #{issue_num} | design] {issue_title}\n\n"
                        f"Produce a read-only 1-page mini-design JSON {{status,title,markdown}} without editing files.\n\n"
                        f"Issue body:\n{issue.get('body', '')}"
                    )
                    design_out = _invoke_phase(work_dir, cfg, "design", prompt, agy_bin=agy_bin, runner=runner)
                    validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="design", runner=runner)
                    md = str(design_out.get("markdown") or "").strip()
                    if not md or scan_content("<content>", md.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        raise SafetyViolation("design_output_unsafe_or_empty")
                    runner(
                        [gh, "issue", "comment", str(issue_num), "--repo", cfg.repo, "--body", md],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    status = {"project": cfg.project, "state": "design_posted", "issue": issue_num, "ts": _now_iso()}
                    state["consecutive_failures"] = 0
                else:
                    branch = f"autofix/issue-{issue_num}"
                    runner(["git", "checkout", "-B", branch], cwd=work_dir, check=True, capture_output=True, text=True)
                    red_prompt = (
                        f"[Issue #{issue_num} | red] {issue_title}\n\n"
                        f"Edit ONLY test files under {cfg.autofix.test_path_prefixes} to reproduce the bug. "
                        f"Return JSON {{status,test_files,test_targets,failure_summary}}.\n\n{issue.get('body', '')}"
                    )
                    red_out = _invoke_phase(work_dir, cfg, "red", red_prompt, agy_bin=agy_bin, runner=runner)
                    red_info = validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="red", runner=runner)
                    frozen = hash_files(work_dir, red_out.get("test_files") or red_info["changed_files"])

                    green_prompt = (
                        f"[Issue #{issue_num} | green] {issue_title}\n\n"
                        f"Fix the bug without modifying frozen test files {sorted(frozen)}. "
                        f"Return JSON {{status,summary,changed_files}}."
                    )
                    green_out = _invoke_phase(work_dir, cfg, "green", green_prompt, agy_bin=agy_bin, runner=runner)
                    verify_frozen_hashes(work_dir, frozen)
                    green_info = validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="green", runner=runner)

                    ok, verify_msg = run_verify(work_dir, cfg, tier="1", runner=runner)
                    if not ok:
                        raise ValueError(f"tier1_verify_failed: {verify_msg}")
                    if green_info["behavioral_touched"] and cfg.verify.eval_cmd:
                        ev = runner(list(cfg.verify.eval_cmd), cwd=work_dir, check=False, capture_output=True, text=True)
                        if ev.returncode != 0:
                            raise ValueError("eval_failed")

                    review_prompt = (
                        f"[Issue #{issue_num} | review] {issue_title}\n\n"
                        f"Adversarially review the diff against {base_ref} without editing files. "
                        f"Return JSON {{verdict,summary,findings}}."
                    )
                    review_out = _invoke_phase(work_dir, cfg, "review", review_prompt, agy_bin=agy_bin, runner=runner)
                    verify_frozen_hashes(work_dir, frozen)
                    if review_out.get("verdict") != "approve":
                        raise ValueError(f"review_rejected: {review_out.get('summary', '')}")

                    runner(["git", "add", "-A"], cwd=work_dir, check=True, capture_output=True, text=True)
                    runner(
                        ["git", "commit", "-m", f"fix(#{issue_num}): {issue_title[:64]}"],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    runner(
                        ["git", "push", "--force-with-lease", "-u", cfg.ops.remote, branch],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    pr_body = (
                        f"Draft autofix for #{issue_num}.\n\n"
                        f"- Summary: {green_out.get('summary', '')}\n"
                        f"- Verification: {verify_msg}\n"
                        f"- Review verdict: {review_out.get('verdict')}\n"
                    )
                    if scan_content("<content>", pr_body.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        raise SafetyViolation("outgoing_pr_body_unsafe")
                    runner(
                        [
                            gh,
                            "pr",
                            "create",
                            "--draft",
                            "--repo",
                            cfg.repo,
                            "--base",
                            cfg.default_branch,
                            "--head",
                            branch,
                            "--title",
                            f"fix(#{issue_num}): {issue_title}",
                            "--body",
                            pr_body,
                        ],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    status = {"project": cfg.project, "state": "pr_opened", "issue": issue_num, "branch": branch, "ts": _now_iso()}
                    state["consecutive_failures"] = 0
            except Exception as exc:
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if state["consecutive_failures"] >= cfg.autofix.max_consecutive_failures:
                    state["paused"] = True
                status = {
                    "project": cfg.project,
                    "state": "failed",
                    "issue": issue_num,
                    "error": str(exc)[:400],
                    "paused": state["paused"],
                    "ts": _now_iso(),
                }
            finally:
                if ephemeral and work_dir.exists():
                    runner(["git", "worktree", "remove", "--force", str(work_dir)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            send_ops_notification(
                f"autofix {status['state']} (issue #{issue_num})",
                project=cfg.project,
                source="autofix",
                runner=runner,
            )
            return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def install_launch_agent(
    repo: Path,
    *,
    devkit_bin: str,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    """Install a macOS LaunchAgent for scheduled autofix runs."""
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.autofix"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-autofix.sh",
        [devkit_bin, "autofix", "run", "--repo", str(cfg.repo_root), "--once"],
    )
    log_dir, _, _, _ = state_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    intervals = []
    for hhmm in cfg.autofix.schedule_times:
        h, m = (int(x) for x in hhmm.split(":"))
        intervals.append({"Hour": h, "Minute": m})
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartCalendarInterval": intervals,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": False,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded TDD auto-fix and mini-design worker.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--design-only", action="store_true")
    p_run.add_argument("--issue", type=int, default=None)
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = state_paths(cfg)
        atomic_private_json(state_path, {"consecutive_failures": 0, "paused": False}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    result = run_once(
        repo,
        dry_run=args.dry_run,
        design_only=args.design_only,
        issue_override=args.issue,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("failed", "paused") else 1
