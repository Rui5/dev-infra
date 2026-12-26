"""Provision an independent <project>-live clone and migrate managed LaunchAgents safely."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import plistlib
import secrets
import stat
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.config import load_project_config
from dev_infra.fs import StorageError, sync_directory, write_launch_agent_plist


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


_MAX_WRAPPER_BYTES = 256 * 1024


def _atomic_write_script(target: Path, data: bytes) -> None:
    """Atomically replace a non-symlink wrapper script with mode 0755."""
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked wrapper script: {target}")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
    try:
        os.fchmod(fd, 0o755)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        sync_directory(target.parent)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    finally:
        if fd >= 0:
            os.close(fd)


def _plan_wrapper_migration(prog_args: Sequence[Any], src_str: str, dst_str: str) -> tuple[Optional[Path], Optional[str], Optional[bytes]]:
    """Inspect ProgramArguments[0] for a wrapper script referencing src_str."""
    if not prog_args or not isinstance(prog_args[0], str):
        return None, None, None
    wrapper_path = Path(prog_args[0]).expanduser()
    if not wrapper_path.is_absolute():
        return None, None, None
    if wrapper_path.is_symlink():
        target_has_src = False
        try:
            st = wrapper_path.stat()
            if stat.S_ISREG(st.st_mode) and st.st_size <= _MAX_WRAPPER_BYTES:
                raw = wrapper_path.read_bytes()
                target_has_src = b"\x00" not in raw and src_str in raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            target_has_src = False
        if target_has_src or wrapper_path.suffix == ".sh":
            raise StorageError(f"Refusing symlinked wrapper script: {wrapper_path}")
        return None, None, None
    try:
        fd = os.open(wrapper_path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return None, None, None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_WRAPPER_BYTES:
            return None, None, None
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read()
    finally:
        if fd >= 0:
            os.close(fd)
    if b"\x00" in raw:
        return None, None, None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None, None, None
    if src_str not in text:
        return wrapper_path, "unchanged", None
    return wrapper_path, "pending", text.replace(src_str, dst_str).encode("utf-8")


def migrate_launch_agents(
    from_repo: Path,
    to_repo: Path,
    *,
    labels: Sequence[str],
    agents_dir: Optional[Path] = None,
    apply: bool = False,
) -> dict[str, Any]:
    """Rewrite ProgramArguments/WorkingDirectory and wrapper script references in managed LaunchAgents."""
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
        orig_args = data.get("ProgramArguments", [])
        wrapper_path, wrapper_state, wrapper_new_bytes = _plan_wrapper_migration(orig_args, src_str, dst_str)

        plist_changed = False
        new_args = []
        for item in orig_args:
            if isinstance(item, str) and src_str in item:
                new_args.append(item.replace(src_str, dst_str))
                plist_changed = True
            else:
                new_args.append(item)
        if plist_changed:
            data["ProgramArguments"] = new_args
        if isinstance(data.get("WorkingDirectory"), str) and src_str in data["WorkingDirectory"]:
            data["WorkingDirectory"] = data["WorkingDirectory"].replace(src_str, dst_str)
            plist_changed = True

        wrapper_changed = wrapper_new_bytes is not None
        if wrapper_changed and apply and wrapper_path is not None and wrapper_new_bytes is not None:
            _atomic_write_script(wrapper_path, wrapper_new_bytes)
        if plist_changed and apply:
            write_launch_agent_plist(plist_path, data)

        overall_changed = plist_changed or wrapper_changed
        entry: dict[str, Any] = {
            "label": label,
            "plist": str(plist_path),
            "status": ("migrated" if apply else "would_migrate") if overall_changed else "unchanged",
        }
        if wrapper_path is not None and wrapper_state is not None:
            entry["wrapper"] = str(wrapper_path)
            entry["wrapper_status"] = ("migrated" if apply else "would_migrate") if wrapper_changed else wrapper_state
        planned.append(entry)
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
