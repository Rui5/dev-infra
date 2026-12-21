"""Outbound 30-60s event dispatcher waking coder and reviewer workers without open ports."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Callable, Optional, Sequence

from dev_infra import autofix_worker, reviewer_worker
from dev_infra.config import ProjectConfig, load_project_config
from dev_infra.fs import (
    LockBusy,
    atomic_private_json,
    exclusive_lock,
    private_directory,
    read_private,
    secure_service_log,
    write_exec_wrapper,
    write_launch_agent_plist,
)
from dev_infra.ship_pr import resolve_gh_bin


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/dispatch"
    return log_dir, log_dir / "status.json", log_dir / "dispatch.lock"


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, status_path, _ = state_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def run_once(
    repo: Path,
    *,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    reviewer_fn: Callable[..., dict[str, Any]] = reviewer_worker.run_once,
    revision_fn: Callable[..., dict[str, Any]] = autofix_worker.run_pr_revision,
    coder_fn: Callable[..., dict[str, Any]] = autofix_worker.run_once,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Poll GitHub outbound and dispatch exactly one highest-priority task."""
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            gh = resolve_gh_bin(gh_bin)
            prs_proc = runner(
                [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number,headRefName,headRefOid,labels"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            prs = json.loads(prs_proc.stdout or "[]")
            rev_state_path = reviewer_worker.state_paths(cfg)[1]
            reviewed_map: dict[str, str] = {}
            if rev_state_path.exists():
                try:
                    reviewed_map = dict(json.loads(read_private(rev_state_path)).get("reviewed_shas") or {})
                except (OSError, ValueError):
                    reviewed_map = {}

            # Priority 1: unreviewed PR labeled review:needed
            for pr in sorted(prs, key=lambda x: int(x.get("number", 0))):
                labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr.get("labels") or [])}
                pr_num = int(pr.get("number", 0))
                sha = str(pr.get("headRefOid") or "")
                if autofix_worker.REVIEW_NEEDED in labels and reviewed_map.get(str(pr_num)) != sha:
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "reviewer", "pr": pr_num, "dry_run": True}
                    out = reviewer_fn(repo, pr_override=pr_num, gh_bin=gh_bin, runner=runner)
                    status = {"project": cfg.project, "dispatched": "reviewer", "pr": pr_num, "result": out, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status

            # Priority 2: PR labeled review:changes-requested
            for pr in sorted(prs, key=lambda x: int(x.get("number", 0))):
                labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr.get("labels") or [])}
                pr_num = int(pr.get("number", 0))
                if autofix_worker.REVIEW_CHANGES_REQUESTED in labels and autofix_worker.AUTO_NEEDS_HUMAN not in labels:
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "revision", "pr": pr_num, "dry_run": True}
                    out = revision_fn(repo, pr_override=pr_num, gh_bin=gh_bin, runner=runner)
                    status = {"project": cfg.project, "dispatched": "revision", "pr": pr_num, "result": out, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status

            # Priority 3: eligible issue (auto:design or auto:ready)
            issues_proc = runner(
                [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--limit", "100", "--json", "number,title,body,author,labels,state"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            issues = json.loads(issues_proc.stdout or "[]")
            selected = autofix_worker.select_eligible_issue(issues, cfg)
            if selected is not None:
                issue, mode = selected
                issue_num = int(issue["number"])
                if dry_run:
                    return {"project": cfg.project, "dispatched": "coder", "issue": issue_num, "mode": mode, "dry_run": True}
                out = coder_fn(repo, issue_override=issue_num, split_review=True, gh_bin=gh_bin, runner=runner)
                status = {"project": cfg.project, "dispatched": "coder", "issue": issue_num, "result": out, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            status = {"project": cfg.project, "dispatched": None, "state": "idle", "ts": _now_iso()}
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            return status
    except LockBusy:
        return {"project": cfg.project, "dispatched": None, "state": "busy", "ts": _now_iso()}


def install_launch_agent(
    repo: Path,
    *,
    devkit_bin: str,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.dispatch"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-dispatch.sh",
        [devkit_bin, "dispatch", "run", "--repo", str(cfg.repo_root), "--once"],
    )
    log_dir, _, _ = state_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": cfg.autofix.dispatch_interval_seconds,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": True,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Outbound event dispatcher for coder and reviewer workers.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    from dev_infra import design_reviewer

    def _rev(r, **kw):
        return reviewer_worker.run_once(r, arbiter_fn=design_reviewer.run_arbiter, **kw)

    def _revs(r, **kw):
        return autofix_worker.run_pr_revision(r, arbiter_fn=design_reviewer.run_arbiter, **kw)

    def _cod(r, **kw):
        return autofix_worker.run_once(r, design_reviewer_fn=design_reviewer.review_design, **kw)

    if args.once or args.dry_run:
        res = run_once(repo, dry_run=args.dry_run, reviewer_fn=_rev, revision_fn=_revs, coder_fn=_cod)
        print(json.dumps(res, indent=2))
        return 0

    interval = max(15, cfg.autofix.dispatch_interval_seconds)
    while True:
        run_once(repo, reviewer_fn=_rev, revision_fn=_revs, coder_fn=_cod)
        time.sleep(interval)
