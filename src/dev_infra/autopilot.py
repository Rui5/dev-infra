"""Host-wide fleet autopilot orchestrating dispatch, deploy-watcher, and watchdog across repos."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any, Callable, Optional, Sequence

from dev_infra import auto_heal, deploy_watcher, design_reviewer, dispatcher, fleet, incidents, scout, watchdog
from dev_infra.autofix_worker import (
    run_main_ci_self_heal,
    run_once as coder_run_once,
    run_pr_revision,
    run_pr_self_heal,
)
from dev_infra.config import CONFIG_FILENAME, ConfigError, load_project_config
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
from dev_infra.reviewer_worker import run_once as reviewer_run_once

DEFAULT_STATE_DIR = Path.home() / ".config/dev-infra"
AUTOPILOT_LABEL = "org.devkit.autopilot"
_SKIP_SUFFIXES = ("-work", "-worker", "-live", "-data")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _resolve_state_dir(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    return DEFAULT_STATE_DIR


def _state_paths(state_dir: Optional[Path] = None) -> tuple[Path, Path, Path]:
    base = _resolve_state_dir(state_dir)
    return base, base / "autopilot-status.json", base / "autopilot.lock"


def read_status(state_dir: Optional[Path] = None) -> dict[str, Any]:
    _, status_path, _ = _state_paths(state_dir)
    if not status_path.exists():
        return {"state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"state": "corrupt_status"}


def discover_projects(
    search_root: Path,
    *,
    register: bool = False,
    registry_path: Optional[Path] = None,
) -> list[dict[str, Any]]:
    """Scan immediate subdirectories of search_root for git repos with .dev-infra.json."""
    root = Path(search_root).expanduser().resolve()
    if not root.is_dir():
        return []
    found: list[dict[str, Any]] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if any(entry.name.endswith(sfx) for sfx in _SKIP_SUFFIXES):
            continue
        if not (entry / CONFIG_FILENAME).is_file() or not (entry / ".git").exists():
            continue
        try:
            cfg = load_project_config(entry)
        except (ConfigError, OSError) as exc:
            found.append({"path": str(entry), "error": str(exc)})
            continue
        if register:
            fleet.register_project(cfg.repo_root, registry_path=registry_path)
        found.append(
            {
                "project": cfg.project,
                "repo_root": str(cfg.repo_root),
                "repo": cfg.repo,
                "tier2_auto_ship": cfg.autofix.tier2_auto_ship,
                "tier3_auto_ship": cfg.autofix.tier3_auto_ship,
                "auto_promote_roadmap": cfg.autofix.auto_promote_roadmap,
                "auto_triage_issues": cfg.autofix.auto_triage_issues,
                "auto_heal_pr_ci": cfg.autofix.auto_heal_pr_ci,
                "scout_enabled": cfg.autofix.scout_enabled,
                "auto_file_incidents": cfg.ops.auto_file_incidents,
                "has_live_checkout": bool(
                    cfg.paths.live_checkout and (cfg.paths.live_checkout / ".git").is_dir()
                ),
                "has_health_url": bool(cfg.ops.health_url),
                "registered": register,
            }
        )
    return found


def _default_dispatch(repo_root: Path, **kw: Any) -> dict[str, Any]:
    def _rev(r: Path, **rkw: Any) -> dict[str, Any]:
        return reviewer_run_once(r, arbiter_fn=design_reviewer.run_arbiter, **rkw)

    def _revs(r: Path, **rkw: Any) -> dict[str, Any]:
        return run_pr_revision(r, arbiter_fn=design_reviewer.run_arbiter, **rkw)

    def _cod(r: Path, **rkw: Any) -> dict[str, Any]:
        return coder_run_once(r, design_reviewer_fn=design_reviewer.review_design, **rkw)

    return dispatcher.run_once(
        repo_root,
        dry_run=kw.get("dry_run", False),
        reviewer_fn=_rev,
        revision_fn=_revs,
        coder_fn=_cod,
        self_heal_fn=run_pr_self_heal,
        main_heal_fn=run_main_ci_self_heal,
        scout_fn=scout.run_once,
        runner=kw.get("runner", subprocess.run),
    )


def sync_clean_dev_infra_checkout(
    repo_root: Optional[Path] = None,
    *,
    dry_run: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Fast-forward a clean primary dev-infra main checkout when origin/main advances."""
    root = Path(repo_root) if repo_root is not None else Path(__file__).resolve().parents[2]
    if not (root / ".git").is_dir():
        return {"state": "skipped", "reason": "not_primary_checkout"}
    br = runner(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root, check=False, capture_output=True, text=True)
    if br.returncode != 0 or (br.stdout or "").strip() != "main":
        return {"state": "skipped", "reason": "not_on_main"}
    st = runner(["git", "status", "--porcelain"], cwd=root, check=False, capture_output=True, text=True)
    if st.returncode != 0 or (st.stdout or "").strip():
        return {"state": "skipped", "reason": "dirty"}
    if not dry_run:
        runner(["git", "fetch", "origin", "main"], cwd=root, check=False, capture_output=True, text=True)
    loc = runner(["git", "rev-parse", "HEAD"], cwd=root, check=False, capture_output=True, text=True)
    rem = runner(["git", "rev-parse", "origin/main"], cwd=root, check=False, capture_output=True, text=True)
    local_sha, remote_sha = (loc.stdout or "").strip(), (rem.stdout or "").strip()
    if not local_sha or not remote_sha or loc.returncode != 0 or rem.returncode != 0:
        return {"state": "skipped", "reason": "rev_parse_failed"}
    if local_sha == remote_sha:
        return {"state": "up_to_date", "sha": local_sha[:8]}
    anc = runner(["git", "merge-base", "--is-ancestor", "HEAD", "origin/main"], cwd=root, check=False, capture_output=True, text=True)
    if anc.returncode != 0:
        return {"state": "skipped", "reason": "diverged"}
    if dry_run:
        return {"state": "would_update", "from": local_sha[:8], "to": remote_sha[:8]}
    mg = runner(["git", "merge", "--ff-only", "origin/main"], cwd=root, check=False, capture_output=True, text=True)
    if mg.returncode != 0:
        return {"state": "skipped", "reason": "ff_failed"}
    return {"state": "updated", "from": local_sha[:8], "to": remote_sha[:8]}


def run_fleet_cycle(
    *,
    registry_path: Optional[Path] = None,
    state_dir: Optional[Path] = None,
    project_filter: Optional[str] = None,
    skip_ops: bool = False,
    dry_run: bool = False,
    dispatch_fn: Callable[..., dict[str, Any]] = _default_dispatch,
    deploy_fn: Callable[..., dict[str, Any]] = deploy_watcher.run_poll,
    watchdog_fn: Callable[..., dict[str, Any]] = watchdog.run_check,
    self_update_fn: Optional[Callable[..., dict[str, Any]]] = sync_clean_dev_infra_checkout,
    agents_dir: Optional[Path] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Run one fault-isolated autopilot pass across all registered projects."""
    base, status_path, lock_path = _state_paths(state_dir)
    private_directory(base)
    reg_file = fleet.resolve_registry_path(registry_path)
    reg: dict[str, dict[str, Any]] = {}
    if reg_file.exists():
        raw = json.loads(read_private(reg_file))
        if isinstance(raw, dict):
            reg = {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}

    try:
        with exclusive_lock(lock_path):
            self_upd: dict[str, Any] = {"state": "skipped", "reason": "disabled"}
            if self_update_fn is not None:
                try:
                    self_upd = self_update_fn(dry_run=dry_run, runner=runner)
                except Exception as exc:
                    self_upd = {"state": "skipped", "reason": str(exc)[:120]}
            results: list[dict[str, Any]] = []
            for name in sorted(reg):
                if project_filter and name != project_filter:
                    continue
                entry = reg[name]
                repo_root = Path(entry.get("repo_root") or "")
                proj_res: dict[str, Any] = {"project": name, "repo_root": str(repo_root)}
                try:
                    cfg = load_project_config(repo_root)
                except (ConfigError, OSError) as exc:
                    proj_res["error"] = f"config_error: {exc}"
                    results.append(proj_res)
                    continue

                if cfg.repo:
                    try:
                        proj_res["dispatch"] = dispatch_fn(cfg.repo_root, dry_run=dry_run, runner=runner)
                    except Exception as exc:
                        proj_res["dispatch_error"] = str(exc)[:300]
                else:
                    proj_res["dispatch"] = {"state": "skipped", "reason": "no_repo_slug"}

                if not skip_ops:
                    ops_target = (
                        cfg.paths.live_checkout
                        if cfg.paths.live_checkout is not None and (cfg.paths.live_checkout / ".git").is_dir()
                        else cfg.repo_root
                    )
                    proj_res["ops_target"] = str(ops_target)
                    manage_deploy, deploy_reason = auto_heal.should_autopilot_manage_ops(
                        cfg, kind="deploy", agents_dir=agents_dir
                    )
                    if manage_deploy:
                        try:
                            proj_res["deploy"] = deploy_fn(
                                ops_target,
                                dry_run=dry_run,
                                incident_hook=incidents.file_incident_issue,
                                runner=runner,
                            )
                        except Exception as exc:
                            proj_res["deploy_error"] = str(exc)[:300]
                    else:
                        proj_res["deploy"] = {"state": "skipped", "reason": deploy_reason}

                    manage_wd, wd_reason = auto_heal.should_autopilot_manage_ops(
                        cfg, kind="watchdog", agents_dir=agents_dir
                    )
                    if manage_wd:
                        try:
                            proj_res["watchdog"] = watchdog_fn(
                                ops_target,
                                dry_run=dry_run,
                                incident_hook=incidents.file_incident_issue,
                                runner=runner,
                            )
                        except Exception as exc:
                            proj_res["watchdog_error"] = str(exc)[:300]
                    else:
                        proj_res["watchdog"] = {"state": "skipped", "reason": wd_reason}

                results.append(proj_res)

            summary: dict[str, Any] = {
                "state": "dry_run" if dry_run else "ok",
                "projects_checked": len(results),
                "results": results,
                "ts": _now_iso(),
            }
            if self_upd.get("state") in {"updated", "would_update"}:
                summary["self_update"] = self_upd
            if not dry_run:
                atomic_private_json(status_path, summary)
            return summary
    except LockBusy:
        return {"state": "busy", "ts": _now_iso()}


def install_launch_agent(
    *,
    devkit_bin: str,
    interval: int = 45,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
    dry_run: bool = False,
    load: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Generate (and optionally load with --load) the host-wide org.devkit.autopilot LaunchAgent."""
    base_home = Path(home) if home is not None else Path.home()
    wrapper_path = base_home / ".local/bin/devkit-autopilot.sh"
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    plist_path = target_dir / f"{AUTOPILOT_LABEL}.plist"
    log_dir = base_home / ".config/dev-infra/logs/autopilot"
    stdout_log = log_dir / "launchd.out.log"
    stderr_log = log_dir / "launchd.err.log"
    uid = os.getuid()
    load_cmd = ["launchctl", "bootstrap", f"gui/{uid}", str(plist_path)]
    bootout_cmd = ["launchctl", "bootout", f"gui/{uid}", str(plist_path)]

    result: dict[str, Any] = {
        "label": AUTOPILOT_LABEL,
        "wrapper": str(wrapper_path),
        "plist": str(plist_path),
        "interval_seconds": max(15, int(interval)),
        "log_dir": str(log_dir),
        "load_command": load_cmd,
        "dry_run": dry_run,
        "loaded": False,
    }
    if dry_run:
        return result

    wrapper = write_exec_wrapper(wrapper_path, [devkit_bin, "autopilot", "run", "--once"])
    secure_service_log(stdout_log)
    secure_service_log(stderr_log)
    plist = {
        "Label": AUTOPILOT_LABEL,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": max(15, int(interval)),
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": True,
    }
    write_launch_agent_plist(plist_path, plist)
    if load:
        runner(bootout_cmd, check=False, capture_output=True, text=True)
        proc = runner(load_cmd, check=False, capture_output=True, text=True)
        result["loaded"] = proc.returncode == 0
        if proc.returncode != 0:
            result["load_error"] = (proc.stderr or proc.stdout).strip()[-300:]
    return result


def uninstall_launch_agent(
    *,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
    unload: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Optionally unload and remove the org.devkit.autopilot LaunchAgent plist and wrapper."""
    base_home = Path(home) if home is not None else Path.home()
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    plist_path = target_dir / f"{AUTOPILOT_LABEL}.plist"
    wrapper_path = base_home / ".local/bin/devkit-autopilot.sh"
    unloaded = False
    if unload:
        uid = os.getuid()
        proc = runner(["launchctl", "bootout", f"gui/{uid}", str(plist_path)], check=False, capture_output=True, text=True)
        unloaded = proc.returncode == 0
    removed_plist = False
    if plist_path.exists():
        plist_path.unlink()
        removed_plist = True
    removed_wrapper = False
    if wrapper_path.exists():
        wrapper_path.unlink()
        removed_wrapper = True
    return {
        "label": AUTOPILOT_LABEL,
        "unloaded": unloaded,
        "removed_plist": removed_plist,
        "removed_wrapper": removed_wrapper,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Host-wide fleet autopilot daemon.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_disc = sub.add_parser("discover")
    p_disc.add_argument("--root", default=str(Path.home() / "Projects"))
    p_disc.add_argument("--register", action="store_true")

    p_run = sub.add_parser("run")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--project", default=None)
    p_run.add_argument("--skip-ops", action="store_true")
    p_run.add_argument("--interval", type=int, default=45)

    sub.add_parser("status")

    p_inst = sub.add_parser("install")
    p_inst.add_argument("--interval", type=int, default=45)
    p_inst.add_argument("--dry-run", action="store_true")
    p_inst.add_argument("--load", action="store_true")

    p_uninst = sub.add_parser("uninstall")
    p_uninst.add_argument("--unload", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "discover":
        items = discover_projects(Path(args.root), register=args.register)
        print(json.dumps(items, indent=2))
        return 0
    if args.cmd == "status":
        print(json.dumps(read_status(), indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        res = install_launch_agent(
            devkit_bin=devkit_bin,
            interval=args.interval,
            dry_run=args.dry_run,
            load=args.load,
        )
        print(json.dumps(res, indent=2))
        return 0 if (not args.load or res.get("loaded")) else 1
    if args.cmd == "uninstall":
        print(json.dumps(uninstall_launch_agent(unload=args.unload), indent=2))
        return 0

    if args.once or args.dry_run:
        res = run_fleet_cycle(
            project_filter=args.project,
            skip_ops=args.skip_ops,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    interval = max(15, int(args.interval))
    while True:
        run_fleet_cycle(project_filter=args.project, skip_ops=args.skip_ops)
        time.sleep(interval)
