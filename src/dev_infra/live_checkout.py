"""Provision an independent <project>-live clone and migrate managed LaunchAgents safely."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import plistlib
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.config import load_project_config
from dev_infra.fs import write_launch_agent_plist


def _run_git(
    cwd: Optional[Path],
    args: Sequence[str],
    *,
    check: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(["git", *args], cwd=cwd, check=check, capture_output=True, text=True)


def inspect_checkout(path: Path, *, runner: Callable[..., subprocess.CompletedProcess] = subprocess.run) -> dict[str, Any]:
    target = Path(path).expanduser()
    if not target.exists():
        return {"path": str(target), "exists": False}
    dot_git = target / ".git"
    is_independent = dot_git.is_dir()
    branch = _run_git(target, ["rev-parse", "--abbrev-ref", "HEAD"], check=False, runner=runner).stdout.strip()
    sha = _run_git(target, ["rev-parse", "HEAD"], check=False, runner=runner).stdout.strip()
    dirty = bool(_run_git(target, ["status", "--porcelain"], check=False, runner=runner).stdout.strip())
    return {
        "path": str(target.resolve()),
        "exists": True,
        "independent_clone": is_independent,
        "branch": branch,
        "sha": sha,
        "dirty": dirty,
    }


def init_live_checkout(
    repo: Path,
    *,
    target_dir: Optional[Path] = None,
    dry_run: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Create an independent clean clone (never a linked worktree) at paths.live_checkout."""
    cfg = load_project_config(repo)
    dest = (target_dir or cfg.paths.live_checkout or (cfg.repo_root.parent / f"{cfg.project}-live")).expanduser()
    if dest.exists():
        raise ValueError(f"Live checkout target already exists: {dest}")
    remote_proc = _run_git(cfg.repo_root, ["remote", "get-url", cfg.ops.remote], check=False, runner=runner)
    clone_url = remote_proc.stdout.strip() if remote_proc.returncode == 0 and remote_proc.stdout.strip() else str(cfg.repo_root)
    if dry_run:
        return {
            "dry_run": True,
            "source": clone_url,
            "target": str(dest),
            "branch": cfg.default_branch,
        }
    _run_git(
        None,
        ["clone", "--branch", cfg.default_branch, "--single-branch", clone_url, str(dest)],
        runner=runner,
    )
    return {
        "dry_run": False,
        "source": clone_url,
        "target": str(dest.resolve()),
        "status": inspect_checkout(dest, runner=runner),
    }


def migrate_launch_agents(
    from_repo: Path,
    to_repo: Path,
    *,
    labels: Sequence[str],
    agents_dir: Optional[Path] = None,
    apply: bool = False,
) -> dict[str, Any]:
    """Rewrite ProgramArguments/WorkingDirectory references in managed LaunchAgent plists."""
    src_str = str(Path(from_repo).expanduser().resolve())
    dst_str = str(Path(to_repo).expanduser().resolve())
    if src_str == dst_str:
        raise ValueError("Source and destination checkout paths must differ")
    base_dir = Path(agents_dir).expanduser() if agents_dir is not None else (Path.home() / "Library/LaunchAgents")
    planned: list[dict[str, Any]] = []

    for label in labels:
        plist_path = base_dir / f"{label}.plist"
        if not plist_path.is_file():
            planned.append({"label": label, "plist": str(plist_path), "status": "missing"})
            continue
        data = plistlib.loads(plist_path.read_bytes())
        changed = False
        new_args = []
        for item in data.get("ProgramArguments", []):
            if isinstance(item, str) and src_str in item:
                new_args.append(item.replace(src_str, dst_str))
                changed = True
            else:
                new_args.append(item)
        if changed:
            data["ProgramArguments"] = new_args
        if isinstance(data.get("WorkingDirectory"), str) and src_str in data["WorkingDirectory"]:
            data["WorkingDirectory"] = data["WorkingDirectory"].replace(src_str, dst_str)
            changed = True
        if changed and apply:
            write_launch_agent_plist(plist_path, data)
        planned.append(
            {
                "label": label,
                "plist": str(plist_path),
                "status": ("migrated" if apply else "would_migrate") if changed else "unchanged",
            }
        )
    return {"apply": apply, "from": src_str, "to": dst_str, "agents": planned}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Provision an independent live checkout and migrate LaunchAgents.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_status = sub.add_parser("status")
    p_status.add_argument("--repo", default=".")
    p_init = sub.add_parser("init")
    p_init.add_argument("--repo", default=".")
    p_init.add_argument("--target", default=None)
    p_init.add_argument("--dry-run", action="store_true")
    p_mig = sub.add_parser("migrate")
    p_mig.add_argument("--repo", default=".")
    p_mig.add_argument("--from", dest="from_dir", required=True)
    p_mig.add_argument("--to", dest="to_dir", required=True)
    p_mig.add_argument("--agents-dir", default=None)
    p_mig.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    try:
        if args.cmd == "status":
            live_dir = cfg.paths.live_checkout or (cfg.repo_root.parent / f"{cfg.project}-live")
            print(
                json.dumps(
                    {
                        "project": cfg.project,
                        "dev": inspect_checkout(cfg.repo_root),
                        "live": inspect_checkout(live_dir),
                        "managed_agents": list(cfg.ops.managed_agents),
                    },
                    indent=2,
                )
            )
            return 0
        if args.cmd == "init":
            res = init_live_checkout(
                repo,
                target_dir=Path(args.target) if args.target else None,
                dry_run=args.dry_run,
            )
            print(json.dumps(res, indent=2))
            return 0
        labels = cfg.ops.managed_agents or (
            f"{cfg.ops.launchd_prefix}.watchdog",
            f"{cfg.ops.launchd_prefix}.deploy",
            f"{cfg.ops.launchd_prefix}.autofix",
        )
        res = migrate_launch_agents(
            Path(args.from_dir),
            Path(args.to_dir),
            labels=labels,
            agents_dir=Path(args.agents_dir) if args.agents_dir else None,
            apply=args.apply,
        )
        print(json.dumps(res, indent=2))
        return 0
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
