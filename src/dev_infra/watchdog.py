"""Bounded local self-heal watchdog for macOS LaunchAgent-hosted services."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import ssl
import subprocess
import sys
import time
from typing import Any, Callable, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from dev_infra.config import ProjectConfig, load_project_config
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
from dev_infra.ops_notify import send_ops_notification


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def watchdog_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/watchdog"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "watchdog.lock"


def is_quarantined(cfg: ProjectConfig) -> bool:
    return any(
        (cfg.paths.data_root / rel).exists() or (cfg.paths.data_root / rel).is_symlink()
        for rel in cfg.ops.quarantine_files
    )


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_AUTO_CA_RELPATHS = ("config/localhost.crt", "tls/localhost.crt", "config/ca.crt", "tls/ca.crt")


def _is_safe_ca_file(path: Path, *, within: Optional[Path] = None) -> bool:
    """Return True iff path is an existing regular file with no symlink leaf/ancestors or '..' traversal."""
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink() or not candidate.is_file():
        return False
    try:
        resolved = candidate.resolve(strict=True)
    except OSError:
        return False
    if resolved != candidate:
        return False
    if within is not None:
        try:
            within_resolved = Path(within).resolve()
        except OSError:
            return False
        if not resolved.is_relative_to(within_resolved):
            return False
    return True


def resolve_health_ca_file(cfg: ProjectConfig) -> Optional[Path]:
    """Return a non-symlink explicit or auto-discovered loopback HTTPS CA cert path."""
    if cfg.ops.health_ca_file is not None:
        p = Path(cfg.ops.health_ca_file).expanduser()
        return p if _is_safe_ca_file(p) else None
    if not cfg.ops.health_url:
        return None
    parsed = urllib.parse.urlparse(cfg.ops.health_url)
    if parsed.scheme.lower() != "https" or (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return None
    for rel in _AUTO_CA_RELPATHS:
        cand = cfg.paths.data_root / rel
        if _is_safe_ca_file(cand, within=cfg.paths.data_root):
            return cand
    return None


def probe_health_url(
    url: str, *, timeout: float = 3.0, ca_file: Optional[Path] = None
) -> tuple[bool, str]:
    """Perform a loopback HTTP/HTTPS health probe ignoring system proxies."""
    req = urllib.request.Request(url, method="GET")
    try:
        handlers: list[urllib.request.BaseHandler] = [urllib.request.ProxyHandler({})]
        if url.lower().startswith("https://") and ca_file is not None:
            handlers.append(
                urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(ca_file)))
            )
        opener = urllib.request.build_opener(*handlers)
        with opener.open(req, timeout=timeout) as resp:
            code = int(getattr(resp, "status", 200))
            return (200 <= code < 300), f"HTTP {code}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except Exception as exc:
        return False, str(exc)[:180]


def probe_configured_health_url(
    cfg: ProjectConfig, url: str, *, timeout: float = 3.0
) -> tuple[bool, str]:
    """Probe a configured health URL, failing closed if explicit ops.health_ca_file is invalid."""
    ca_file = resolve_health_ca_file(cfg)
    if cfg.ops.health_ca_file is not None and ca_file is None:
        return False, f"invalid_health_ca_file: {cfg.ops.health_ca_file}"
    return probe_health_url(url, timeout=timeout, ca_file=ca_file)


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, _, status_path, _ = watchdog_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def _read_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"restart_timestamps": [], "last_notified": 0.0}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {"restart_timestamps": [], "last_notified": 0.0}
    except (OSError, ValueError):
        return {"restart_timestamps": [], "last_notified": 0.0}


def run_check(
    repo: Path,
    *,
    dry_run: bool = False,
    now_ts: Optional[float] = None,
    prober: Optional[Callable[[str, float], tuple[bool, str]]] = None,
    incident_hook: Optional[Callable[..., dict[str, Any]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run one bounded watchdog probe and restart cycle."""
    cfg = load_project_config(repo)
    log_dir, state_path, status_path, lock_path = watchdog_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    if is_quarantined(cfg):
        status = {"project": cfg.project, "state": "quarantined", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    deploy_lock = cfg.paths.data_root / "logs/deploy/deploy.lock"
    backup_lock = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    if is_lock_held(deploy_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "deploy_in_progress", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status
    if is_lock_held(backup_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_in_progress", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    if not cfg.ops.health_url:
        status = {"project": cfg.project, "state": "unconfigured", "reason": "no_health_url", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    active_prober = prober or (
        lambda u, t: probe_configured_health_url(cfg, u, timeout=t)
    )
    ts = time.time() if now_ts is None else now_ts
    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            ok, detail = active_prober(cfg.ops.health_url, float(cfg.ops.health_timeout_seconds))
            if ok:
                status = {"project": cfg.project, "state": "healthy", "detail": detail, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            window_start = ts - cfg.ops.restart_window_seconds
            recent = [float(x) for x in state.get("restart_timestamps", []) if float(x) >= window_start]
            state["restart_timestamps"] = recent

            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run_unhealthy",
                    "detail": detail,
                    "recent_restarts": len(recent),
                    "budget": cfg.ops.max_restarts_per_window,
                }

            notified = False
            if len(recent) >= cfg.ops.max_restarts_per_window or not cfg.ops.start_command:
                reason = "restart_budget_exhausted" if cfg.ops.start_command else "no_start_command"
                status = {
                    "project": cfg.project,
                    "state": "attention_required",
                    "reason": reason,
                    "detail": detail,
                    "recent_restarts": len(recent),
                    "ts": _now_iso(),
                }
                if ts - float(state.get("last_notified", 0.0)) >= cfg.ops.notification_cooldown_seconds:
                    send_ops_notification(
                        f"service unhealthy ({reason}). Run devkit watchdog status for details.",
                        project=cfg.project,
                        source="watchdog",
                        severity="urgent",
                        runner=runner,
                    )
                    if incident_hook is not None and cfg.ops.auto_file_incidents:
                        incident_hook(
                            cfg,
                            source="watchdog",
                            fingerprint=f"watchdog:{cfg.project}:{reason}",
                            title=f"Watchdog {reason} for {cfg.project}",
                            detail=f"Health probe failed ({detail}); restarts in window={len(recent)}",
                            notify=False,
                            runner=runner,
                        )
                    state["last_notified"] = ts
                    notified = True
                status["notified"] = notified
            else:
                timed_out = False
                try:
                    proc = runner(
                        list(cfg.ops.start_command),
                        cwd=cfg.repo_root,
                        check=False,
                        capture_output=True,
                        text=True,
                        timeout=cfg.ops.restart_timeout_seconds,
                    )
                    rc = proc.returncode
                except subprocess.TimeoutExpired:
                    timed_out = True
                    rc = -1
                recent.append(ts)
                state["restart_timestamps"] = recent
                if timed_out:
                    post_ok = False
                    post_detail = f"start_command timed out after {cfg.ops.restart_timeout_seconds}s"
                else:
                    post_ok, post_detail = active_prober(cfg.ops.health_url, float(cfg.ops.health_timeout_seconds))
                if not timed_out and rc == 0 and post_ok:
                    status = {
                        "project": cfg.project,
                        "state": "restarted_healthy",
                        "detail": post_detail,
                        "recent_restarts": len(recent),
                        "ts": _now_iso(),
                    }
                else:
                    budget_exhausted = len(recent) >= cfg.ops.max_restarts_per_window
                    status = {
                        "project": cfg.project,
                        "state": "restart_failed",
                        "returncode": rc,
                        "detail": post_detail,
                        "recent_restarts": len(recent),
                        "budget": cfg.ops.max_restarts_per_window,
                        "retrying": not budget_exhausted,
                        "notified": False,
                        "ts": _now_iso(),
                    }
                    if (
                        budget_exhausted
                        and ts - float(state.get("last_notified", 0.0)) >= cfg.ops.notification_cooldown_seconds
                    ):
                        send_ops_notification(
                            (
                                "service restart timed out (restart budget exhausted). Run devkit watchdog status for details."
                                if timed_out
                                else "service restart failed health probe (restart budget exhausted). Run devkit watchdog status for details."
                            ),
                            project=cfg.project,
                            source="watchdog",
                            severity="urgent",
                            runner=runner,
                        )
                        if incident_hook is not None and cfg.ops.auto_file_incidents:
                            incident_hook(
                                cfg,
                                source="watchdog",
                                fingerprint=f"watchdog:{cfg.project}:restart_budget_exhausted",
                                title=f"Watchdog restart_budget_exhausted for {cfg.project}",
                                detail=f"Health probe failed ({post_detail}); restarts in window={len(recent)}",
                                notify=False,
                                runner=runner,
                            )
                        state["last_notified"] = ts
                        status["notified"] = True

            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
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
    label = f"{cfg.ops.launchd_prefix}.watchdog"
    base_home = Path(home) if home is not None else Path.home()
    target_repo = (
        cfg.paths.live_checkout
        if cfg.paths.live_checkout is not None and (cfg.paths.live_checkout / ".git").is_dir()
        else cfg.repo_root
    )
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-watchdog.sh",
        [devkit_bin, "watchdog", "run", "--repo", str(target_repo)],
    )
    log_dir, _, _, _ = watchdog_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": cfg.ops.watchdog_interval_seconds,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": True,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded local health watchdog.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "install"):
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
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0
    from dev_infra import incidents

    result = run_check(repo, dry_run=args.dry_run, incident_hook=incidents.file_incident_issue)
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("attention_required", "restart_failed") else 1
