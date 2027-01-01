"""Pull-only GitOps deploy watcher: detached worktree verify, risk-tiered reload, and rollback."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time
from typing import Any, Callable, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra import backup
from dev_infra.commit_safety import scan_git_range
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
from dev_infra.watchdog import is_quarantined, probe_health_url, resolve_health_ca_file


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _in_quiet_window(start_hhmm: str, end_hhmm: str, tz_name: str, *, now: Optional[datetime] = None) -> bool:
    current = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo(tz_name))
    cur_min = current.hour * 60 + current.minute
    sh, sm = (int(x) for x in start_hhmm.split(":"))
    eh, em = (int(x) for x in end_hhmm.split(":"))
    s_min, e_min = sh * 60 + sm, eh * 60 + em
    return (s_min <= cur_min < e_min) if s_min <= e_min else (cur_min >= s_min or cur_min < e_min)


def deploy_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/deploy"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "deploy.lock"


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, _, status_path, _ = deploy_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def _read_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"blocked_shas": []}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {"blocked_shas": []}
    except (OSError, ValueError):
        return {"blocked_shas": []}


def classify_changed_paths(changed_files: Sequence[str], cfg: ProjectConfig) -> str:
    """Classify a remote update into pull_only, pull_and_reload, or pull_only_manual_reload."""
    if any(matches_any_path(p, cfg.ops.manual_reload_paths) for p in changed_files):
        return "pull_only_manual_reload"
    if any(matches_any_path(p, cfg.ops.app_reload_paths) for p in changed_files):
        return "pull_and_reload"
    return "pull_only"


def _run_git(
    cwd: Path,
    args: Sequence[str],
    *,
    check: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(["git", *args], cwd=cwd, check=check, capture_output=True, text=True)


def _run_stage_cmd(
    stage: str,
    command: Sequence[str],
    *,
    cwd: Path,
    timeout: float,
    runner: Callable[..., subprocess.CompletedProcess],
) -> tuple[bool, Optional[str], Optional[subprocess.CompletedProcess]]:
    """Run a deploy lifecycle command, converting TimeoutExpired into a synthetic stage failure."""
    try:
        proc = runner(
            list(command),
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, f"{stage}_timeout", None
    if proc.returncode != 0:
        return False, f"{stage}_failed", proc
    return True, None, proc


def run_poll(
    repo: Path,
    *,
    dry_run: bool = False,
    now: Optional[datetime] = None,
    prober: Optional[Callable[[str, float], tuple[bool, str]]] = None,
    incident_hook: Optional[Callable[..., dict[str, Any]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    verify_retries: int = 2,
    health_retries: int = 3,
    health_retry_delay: float = 0.5,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Poll remote branch, verify in detached worktree, fast-forward, and reload or rollback."""
    cfg = load_project_config(repo)
    log_dir, state_path, status_path, lock_path = deploy_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    if is_quarantined(cfg):
        status = {"project": cfg.project, "state": "quarantined", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    if _in_quiet_window(cfg.ops.backup_quiet_start, cfg.ops.backup_quiet_end, cfg.ops.timezone, now=now):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_quiet_window", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    backup_lock = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    wd_lock = cfg.paths.data_root / "logs/watchdog/watchdog.lock"
    if is_lock_held(backup_lock) or is_lock_held(wd_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "peer_lock_held", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            branch = _run_git(cfg.repo_root, ["rev-parse", "--abbrev-ref", "HEAD"], runner=runner).stdout.strip()
            if branch != cfg.default_branch:
                status = {"project": cfg.project, "state": "deferred", "reason": "repo_not_on_default_branch", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            dirty = _run_git(cfg.repo_root, ["status", "--porcelain"], runner=runner).stdout.strip()
            if dirty:
                status = {"project": cfg.project, "state": "deferred", "reason": "repo_dirty", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            _run_git(cfg.repo_root, ["fetch", cfg.ops.remote, cfg.default_branch], runner=runner)
            local_sha = _run_git(cfg.repo_root, ["rev-parse", "HEAD"], runner=runner).stdout.strip()
            remote_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            remote_sha = _run_git(cfg.repo_root, ["rev-parse", remote_ref], runner=runner).stdout.strip()

            if local_sha == remote_sha:
                status = {"project": cfg.project, "state": "up_to_date", "sha": local_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            state = _read_state(state_path)
            blocked = set(state.get("blocked_shas", []))
            if remote_sha in blocked:
                status = {"project": cfg.project, "state": "blocked_sha", "sha": remote_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            anc = _run_git(cfg.repo_root, ["merge-base", "--is-ancestor", local_sha, remote_sha], check=False, runner=runner)
            if anc.returncode != 0:
                status = {"project": cfg.project, "state": "non_fast_forward", "local_sha": local_sha, "remote_sha": remote_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            findings = scan_git_range(cfg.repo_root, f"{local_sha}..{remote_sha}", cfg=cfg)
            if findings:
                blocked.add(remote_sha)
                state["blocked_shas"] = sorted(blocked)
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                status = {"project": cfg.project, "state": "commit_safety_blocked", "sha": remote_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                send_ops_notification("remote update failed commit safety and was blocked.", project=cfg.project, source="deploy", runner=runner)
                return status

            changed_out = _run_git(cfg.repo_root, ["diff", "--name-only", f"{local_sha}..{remote_sha}"], runner=runner).stdout
            changed_files = [line.strip() for line in changed_out.splitlines() if line.strip()]
            action = classify_changed_paths(changed_files, cfg)

            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run",
                    "local_sha": local_sha,
                    "remote_sha": remote_sha,
                    "action": action,
                    "changed_files": changed_files,
                }

            # Detached worktree verification (build + tier1) before touching main checkout.
            cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
            verify_wt = cfg.paths.worktree_root / f"deploy-verify-{secrets.token_hex(4)}"
            build_ok = True
            build_msg = ""
            try:
                _run_git(cfg.repo_root, ["worktree", "add", "--detach", str(verify_wt), remote_sha], runner=runner)
                if cfg.ops.build_command:
                    ok_build, build_reason, bproc = _run_stage_cmd(
                        "build",
                        cfg.ops.build_command,
                        cwd=verify_wt,
                        timeout=cfg.ops.restart_timeout_seconds,
                        runner=runner,
                    )
                    if not ok_build:
                        build_ok = False
                        if bproc is None:
                            build_msg = f"build timed out after {cfg.ops.restart_timeout_seconds}s"
                        else:
                            build_msg = (bproc.stderr or bproc.stdout or f"build exit {bproc.returncode}").strip()[-400:]
                if build_ok:
                    ok, verify_msg = run_verify(verify_wt, cfg, tier="1", runner=runner)
                else:
                    ok, verify_msg = False, build_msg
            finally:
                if verify_wt.exists():
                    _run_git(cfg.repo_root, ["worktree", "remove", "--force", str(verify_wt)], check=False, runner=runner)

            verify_failures = dict(state.get("verify_failures") or {})
            if not ok:
                fail_count = int(verify_failures.get(remote_sha, 0)) + 1
                verify_failures[remote_sha] = fail_count
                state["verify_failures"] = verify_failures
                max_attempts = max(1, int(verify_retries))
                fail_state = "build_failed" if not build_ok else "verify_failed"
                if fail_count < max_attempts:
                    atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                    status = {
                        "project": cfg.project,
                        "state": "deferred_retry",
                        "reason": fail_state,
                        "sha": remote_sha,
                        "attempt": fail_count,
                        "max_attempts": max_attempts,
                        "detail": verify_msg,
                        "notified": False,
                        "ts": _now_iso(),
                    }
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                verify_failures.pop(remote_sha, None)
                state["verify_failures"] = verify_failures
                blocked.add(remote_sha)
                state["blocked_shas"] = sorted(blocked)
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                status = {
                    "project": cfg.project,
                    "state": fail_state,
                    "sha": remote_sha,
                    "attempts": fail_count,
                    "detail": verify_msg,
                    "ts": _now_iso(),
                }
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                send_ops_notification(
                    f"remote update failed ({fail_state}) after {fail_count} attempts and was not deployed.",
                    project=cfg.project,
                    source="deploy",
                    severity="urgent",
                    runner=runner,
                )
                if incident_hook is not None and cfg.ops.auto_file_incidents:
                    incident_hook(
                        cfg,
                        source="deploy",
                        fingerprint=f"deploy:{fail_state}:{remote_sha[:12]}",
                        title=f"Deploy {fail_state} for {remote_sha[:8]}",
                        detail=verify_msg,
                        failing_sha=remote_sha,
                        notify=False,
                        runner=runner,
                    )
                return status

            if remote_sha in verify_failures:
                verify_failures.pop(remote_sha, None)
                state["verify_failures"] = verify_failures
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)

            _run_git(cfg.repo_root, ["merge", "--ff-only", remote_sha], runner=runner)

            if action == "pull_only":
                status = {"project": cfg.project, "state": "pulled", "action": action, "sha": remote_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            if action == "pull_only_manual_reload":
                status = {"project": cfg.project, "state": "manual_reload_required", "action": action, "sha": remote_sha, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                send_ops_notification(
                    "updated main; manual service reload required.",
                    project=cfg.project,
                    source="deploy",
                    severity="action",
                    runner=runner,
                )
                return status

            # pull_and_reload: stop -> pre-deploy DB snapshot -> build -> migrate -> start -> health probe
            if cfg.ops.stop_command:
                _run_stage_cmd(
                    "stop",
                    cfg.ops.stop_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )

            saved_snapshots: list[tuple[Path, Path]] = []
            if cfg.ops.pre_deploy_snapshot_dbs:
                snap_dir = cfg.paths.data_root / "backups/pre-deploy" / (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
                for rel in cfg.ops.pre_deploy_snapshot_dbs:
                    src_db = cfg.paths.data_root / rel
                    if src_db.exists():
                        dest_db = snap_dir / Path(rel).name
                        backup.snapshot_sqlite_db(src_db, dest_db, repo_root=cfg.repo_root)
                        saved_snapshots.append((src_db, dest_db))

            fail_reason: Optional[str] = None
            if cfg.ops.build_command:
                ok_stage, reason, _ = _run_stage_cmd(
                    "build",
                    cfg.ops.build_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
                if not ok_stage:
                    fail_reason = reason

            if fail_reason is None and cfg.ops.migrate_command:
                ok_stage, reason, _ = _run_stage_cmd(
                    "migrate",
                    cfg.ops.migrate_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
                if not ok_stage:
                    fail_reason = reason

            if fail_reason is None and cfg.ops.start_command:
                ok_stage, reason, _ = _run_stage_cmd(
                    "start",
                    cfg.ops.start_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
                if not ok_stage:
                    fail_reason = reason

            health_ok = True
            health_detail = "no_health_url"
            if fail_reason is None and cfg.ops.health_url:
                attempts = max(1, int(health_retries))
                for attempt in range(attempts):
                    active_prober = prober or (
                        lambda u, t: probe_health_url(u, timeout=t, ca_file=resolve_health_ca_file(cfg))
                    )
                    health_ok, health_detail = active_prober(cfg.ops.health_url, float(cfg.ops.health_timeout_seconds))
                    if health_ok:
                        break
                    if attempt + 1 < attempts and health_retry_delay > 0:
                        sleep_fn(health_retry_delay)
                if not health_ok:
                    fail_reason = "health_failed"

            if fail_reason is None:
                status = {
                    "project": cfg.project,
                    "state": "reloaded",
                    "action": action,
                    "sha": remote_sha,
                    "health": health_detail,
                    "snapshots": len(saved_snapshots),
                    "ts": _now_iso(),
                }
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            # Automatic rollback (code + pre-deploy SQLite snapshots + rebuild) on build/migrate/start/health failure.
            if cfg.ops.stop_command:
                _run_stage_cmd(
                    "stop",
                    cfg.ops.stop_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
            _run_git(cfg.repo_root, ["reset", "--hard", local_sha], runner=runner)
            restored_count = 0
            for orig_db, snap_db in saved_snapshots:
                backup.restore_sqlite_snapshot(snap_db, orig_db, repo_root=cfg.repo_root)
                restored_count += 1
            rollback_build_reason: Optional[str] = None
            if cfg.ops.build_command:
                ok_rb_build, rb_build_reason, _ = _run_stage_cmd(
                    "build",
                    cfg.ops.build_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
                if not ok_rb_build:
                    rollback_build_reason = rb_build_reason
            rollback_start_reason: Optional[str] = None
            if cfg.ops.start_command:
                ok_rb_start, rb_start_reason, _ = _run_stage_cmd(
                    "start",
                    cfg.ops.start_command,
                    cwd=cfg.repo_root,
                    timeout=cfg.ops.restart_timeout_seconds,
                    runner=runner,
                )
                if not ok_rb_start:
                    rollback_start_reason = rb_start_reason
            blocked.add(remote_sha)
            state["blocked_shas"] = sorted(blocked)
            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            status = {
                "project": cfg.project,
                "state": "rolled_back",
                "reason": fail_reason,
                "failed_sha": remote_sha,
                "restored_sha": local_sha,
                "restored_snapshots": restored_count,
                "health": health_detail,
                "ts": _now_iso(),
            }
            if rollback_build_reason is not None:
                status["rollback_build"] = rollback_build_reason
            if rollback_start_reason is not None:
                status["rollback_start"] = rollback_start_reason
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            send_ops_notification(
                f"deploy rolled back ({fail_reason}) for {remote_sha[:8]}.",
                project=cfg.project,
                source="deploy",
                severity="urgent",
                runner=runner,
            )
            if incident_hook is not None and cfg.ops.auto_file_incidents:
                incident_hook(
                    cfg,
                    source="deploy",
                    fingerprint=f"deploy:rollback:{remote_sha[:12]}",
                    title=f"Deploy rolled back ({fail_reason}) for {remote_sha[:8]}",
                    detail=f"Rolled back to {local_sha[:8]}; health={health_detail}; restored_snapshots={restored_count}",
                    failing_sha=remote_sha,
                    notify=False,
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
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.deploy"
    base_home = Path(home) if home is not None else Path.home()
    target_repo = (
        cfg.paths.live_checkout
        if cfg.paths.live_checkout is not None and (cfg.paths.live_checkout / ".git").is_dir()
        else cfg.repo_root
    )
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-deploy.sh",
        [devkit_bin, "deploy-watcher", "run", "--repo", str(target_repo)],
    )
    log_dir, _, _, _ = deploy_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": cfg.ops.poll_interval_seconds,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": True,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Pull-only GitOps deploy watcher.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = deploy_paths(cfg)
        atomic_private_json(state_path, {"blocked_shas": []}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0
    from dev_infra import incidents

    result = run_poll(repo, dry_run=args.dry_run, incident_hook=incidents.file_incident_issue)
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("verify_failed", "rolled_back", "commit_safety_blocked", "non_fast_forward") else 1
