"""Host-level project registry (~/.config/dev-infra/projects.json) and `devkit fleet` dashboard."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any, Callable, Optional, Sequence

from dev_infra import autofix_worker, backup, deploy_watcher, dispatcher, ports, reviewer_worker, scout, watchdog
from dev_infra.config import ConfigError, load_project_config
from dev_infra.fs import atomic_private_json, exclusive_lock, private_directory, read_private
from dev_infra.ship_pr import resolve_gh_bin

DEFAULT_PROJECTS_PATH = Path.home() / ".config/dev-infra/projects.json"


def resolve_registry_path(explicit: Optional[Path] = None) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_path = os.environ.get("DEV_INFRA_PROJECTS_PATH", "").strip()
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_PROJECTS_PATH


def _load_unlocked(path: Path) -> dict[str, dict[str, Any]]:
    if not path.exists():
        return {}
    raw = json.loads(read_private(path))
    if not isinstance(raw, dict):
        return {}
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, dict)}


def register_project(repo_root: Path, *, registry_path: Optional[Path] = None) -> dict[str, Any]:
    """Register or update a repository in the host-level projects.json registry."""
    cfg = load_project_config(Path(repo_root).expanduser().resolve())
    path = resolve_registry_path(registry_path)
    private_directory(path.parent)
    lock_path = path.parent / f".{path.name}.lock"
    entry = {
        "project": cfg.project,
        "repo_root": str(cfg.repo_root),
        "repo": cfg.repo,
    }
    with exclusive_lock(lock_path):
        data = _load_unlocked(path)
        data[cfg.project] = entry
        atomic_private_json(path, data)
    return entry


def unregister_project(project: str, *, registry_path: Optional[Path] = None) -> bool:
    path = resolve_registry_path(registry_path)
    if not path.exists():
        return False
    lock_path = path.parent / f".{path.name}.lock"
    with exclusive_lock(lock_path):
        data = _load_unlocked(path)
        if project not in data:
            return False
        del data[project]
        atomic_private_json(path, data)
    return True


def _git_summary(repo_root: Path, runner: Callable[..., subprocess.CompletedProcess]) -> tuple[str, bool]:
    if not repo_root.exists():
        return "missing", False
    sha_proc = runner(["git", "rev-parse", "--short", "HEAD"], cwd=repo_root, check=False, capture_output=True, text=True)
    sha = sha_proc.stdout.strip() if sha_proc.returncode == 0 else "unknown"
    dirty_proc = runner(["git", "status", "--porcelain"], cwd=repo_root, check=False, capture_output=True, text=True)
    dirty = dirty_proc.returncode == 0 and bool(dirty_proc.stdout.strip())
    return sha, dirty


def collect_fleet_status(
    *,
    registry_path: Optional[Path] = None,
    ports_path: Optional[Path] = None,
    offline: bool = False,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[dict[str, Any]]:
    """Gather health, deploy, worker, backup, disk, and optional GitHub queue status across all repos."""
    reg = _load_unlocked(resolve_registry_path(registry_path))
    port_map = ports.list_ports(registry_path=ports_path)
    rows: list[dict[str, Any]] = []

    for name in sorted(reg):
        entry = reg[name]
        repo_root = Path(entry.get("repo_root") or "")
        try:
            cfg = load_project_config(repo_root)
        except (ConfigError, OSError):
            rows.append({"project": name, "repo_root": str(repo_root), "error": "config_error"})
            continue

        sha, dirty = _git_summary(cfg.repo_root, runner)
        disk_root = cfg.paths.data_root if cfg.paths.data_root.exists() else cfg.repo_root
        free_gib = round(shutil.disk_usage(disk_root).free / (1024 ** 3), 1) if disk_root.exists() else None
        open_prs: Optional[int] = None
        needs_human: Optional[int] = None
        if not offline and cfg.repo:
            try:
                gh = resolve_gh_bin(gh_bin)
                pr_proc = runner(
                    [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number"],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if pr_proc.returncode == 0:
                    open_prs = len(json.loads(pr_proc.stdout or "[]"))
                nh_proc = runner(
                    [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--label", "auto:needs-human", "--json", "number"],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                if nh_proc.returncode == 0:
                    needs_human = len(json.loads(nh_proc.stdout or "[]"))
            except (FileNotFoundError, ValueError, OSError):
                pass

        rows.append(
            {
                "project": cfg.project,
                "repo_root": str(cfg.repo_root),
                "head_sha": sha,
                "dirty": dirty,
                "port": port_map.get(cfg.project),
                "watchdog_state": watchdog.read_status(cfg).get("state"),
                "deploy_state": deploy_watcher.read_status(cfg).get("state"),
                "coder_state": autofix_worker.read_status(cfg).get("state"),
                "reviewer_state": reviewer_worker.read_status(cfg).get("state"),
                "dispatch_state": dispatcher.read_status(cfg).get("state"),
                "scout_state": scout.read_status(cfg).get("state"),
                "backup_state": backup.read_status(cfg).get("state"),
                "free_gib": free_gib,
                "open_prs": open_prs,
                "needs_human": needs_human,
            }
        )
    return rows


def format_fleet_table(rows: Sequence[dict[str, Any]]) -> str:
    if not rows:
        return "No projects registered in fleet registry."
    header = f"{'PROJECT':<20} {'SHA':<10} {'PORT':<6} {'WATCHDOG':<12} {'DEPLOY':<12} {'BACKUP':<10} {'PRs':<4} {'HUMAN':<5}"
    lines = [header, "-" * len(header)]
    for r in rows:
        if r.get("error"):
            lines.append(f"{r['project']:<20} ERROR ({r['error']})")
            continue
        lines.append(
            f"{r['project']:<20} "
            f"{str(r.get('head_sha') or '-') + ('*' if r.get('dirty') else ''):<10} "
            f"{str(r.get('port') or '-'):<6} "
            f"{str(r.get('watchdog_state') or '-'):<12} "
            f"{str(r.get('deploy_state') or '-'):<12} "
            f"{str(r.get('backup_state') or '-'):<10} "
            f"{str(r.get('open_prs') if r.get('open_prs') is not None else '-'):<4} "
            f"{str(r.get('needs_human') if r.get('needs_human') is not None else '-'):<5}"
        )
    return "\n".join(lines)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fleet registry and status dashboard.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_status = sub.add_parser("status")
    p_status.add_argument("--offline", action="store_true")
    p_status.add_argument("--json", action="store_true")
    p_reg = sub.add_parser("register")
    p_reg.add_argument("--repo", default=".")
    p_unreg = sub.add_parser("unregister")
    p_unreg.add_argument("project")
    args = parser.parse_args(argv)

    if args.cmd == "register":
        entry = register_project(Path(args.repo))
        print(json.dumps(entry, indent=2))
        return 0
    if args.cmd == "unregister":
        removed = unregister_project(args.project)
        print(json.dumps({"project": args.project, "removed": removed}, indent=2))
        return 0 if removed else 1

    rows = collect_fleet_status(offline=args.offline)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(format_fleet_table(rows))
    return 0
