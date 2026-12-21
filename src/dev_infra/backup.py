"""Online SQLite backup, retention pruning, and LaunchAgent log rotation (stdlib-only)."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
from typing import Any, Optional, Sequence

from dev_infra.config import ProjectConfig, load_project_config
from dev_infra.fs import (
    LockBusy,
    StorageError,
    atomic_private_json,
    exclusive_lock,
    private_directory,
    private_file,
    read_private,
    secure_service_log,
    sync_directory,
    write_exec_wrapper,
    write_launch_agent_plist,
)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def backup_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/backup"
    lock_path = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    return log_dir, log_dir / "status.json", lock_path


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, status_path, _ = backup_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def snapshot_sqlite_db(src_db: Path, dest_db: Path, *, repo_root: Optional[Path] = None) -> Path:
    """Create a consistent 0600 online backup of a SQLite database without following symlinks."""
    src = Path(src_db)
    private_file(src)
    dest = Path(dest_db)
    private_directory(dest.parent, repo_root=repo_root)
    if dest.is_symlink():
        raise StorageError(f"Refusing symlinked backup destination: {dest}")
    tmp = dest.parent / f".{dest.name}.{secrets.token_hex(6)}.tmp"
    src_conn = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
    dst_conn = sqlite3.connect(tmp)
    try:
        src_conn.backup(dst_conn)
        dst_conn.close()
        src_conn.close()
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
        sync_directory(dest.parent)
    except BaseException:
        try:
            dst_conn.close()
        except sqlite3.Error:
            pass
        try:
            src_conn.close()
        except sqlite3.Error:
            pass
        if tmp.exists():
            tmp.unlink()
        raise
    return dest


def restore_sqlite_snapshot(snapshot_db: Path, target_db: Path, *, repo_root: Optional[Path] = None) -> Path:
    """Atomically restore a verified 0600 SQLite snapshot over target_db (removing stale WAL/SHM)."""
    snap = Path(snapshot_db)
    private_file(snap)
    target = Path(target_db)
    private_directory(target.parent, repo_root=repo_root)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked restore target: {target}")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(6)}.restore"
    shutil.copy2(snap, tmp)
    os.chmod(tmp, 0o600)
    # Remove sidecars from the failed/rolled-back database state before replacing.
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{target}{suffix}")
        if sidecar.exists() and not sidecar.is_symlink():
            sidecar.unlink()
    os.replace(tmp, target)
    os.chmod(target, 0o600)
    sync_directory(target.parent)
    return target


def rotate_service_logs(log_root: Path, *, max_bytes: int, repo_root: Optional[Path] = None) -> list[str]:
    """Rotate oversized launchd.*.log files to .1 (0600) and truncate active files safely."""
    root = Path(log_root)
    if not root.exists():
        return []
    private_directory(root, repo_root=repo_root)
    rotated: list[str] = []
    for candidate in sorted(root.rglob("launchd.*.log")):
        if candidate.is_symlink():
            raise StorageError(f"Refusing symlinked service log: {candidate}")
        private_file(candidate)
        if candidate.stat().st_size <= max_bytes:
            continue
        backup_file = Path(f"{candidate}.1")
        if backup_file.is_symlink():
            raise StorageError(f"Refusing symlinked rotated log: {backup_file}")
        tmp = candidate.parent / f".{backup_file.name}.{secrets.token_hex(4)}.tmp"
        shutil.copy2(candidate, tmp)
        os.chmod(tmp, 0o600)
        os.replace(tmp, backup_file)
        with open(candidate, "r+b") as handle:
            os.fchmod(handle.fileno(), 0o600)
            handle.truncate(0)
            handle.flush()
            os.fsync(handle.fileno())
        sync_directory(candidate.parent)
        rotated.append(str(candidate))
    return rotated


def _discover_dbs(cfg: ProjectConfig) -> list[tuple[str, Path]]:
    items: list[tuple[str, Path]] = []
    if cfg.ops.pre_deploy_snapshot_dbs:
        for rel in cfg.ops.pre_deploy_snapshot_dbs:
            full = cfg.paths.data_root / rel
            if full.exists() or full.is_symlink():
                items.append((rel, full))
        return items
    canon = cfg.paths.data_root / "canonical"
    if canon.is_dir():
        for full in sorted(canon.glob("*.sqlite3")):
            items.append((str(full.relative_to(cfg.paths.data_root)), full))
    return items


def run_backup(
    repo: Path,
    *,
    dry_run: bool = False,
    now: Optional[datetime] = None,
) -> dict[str, Any]:
    """Run online SQLite backups, prune expired snapshots, and rotate LaunchAgent logs."""
    cfg = load_project_config(repo)
    log_dir, status_path, lock_path = backup_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)
    dbs = _discover_dbs(cfg)

    if dry_run:
        return {
            "project": cfg.project,
            "state": "dry_run",
            "dbs": [rel for rel, _ in dbs],
            "retention": cfg.ops.backup_retention_count,
            "max_log_bytes": cfg.ops.max_log_bytes,
        }

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
            sched_root = cfg.paths.data_root / "backups/scheduled"
            target_dir = sched_root / stamp
            private_directory(target_dir, repo_root=cfg.repo_root)

            snapshots: list[str] = []
            for rel, src in dbs:
                dest = target_dir / Path(rel).name
                snapshot_sqlite_db(src, dest, repo_root=cfg.repo_root)
                snapshots.append(str(dest))

            # Prune oldest snapshots beyond retention count.
            existing = sorted(p for p in sched_root.iterdir() if p.is_dir())
            pruned: list[str] = []
            excess = len(existing) - cfg.ops.backup_retention_count
            if excess > 0:
                for old_dir in existing[:excess]:
                    shutil.rmtree(old_dir)
                    pruned.append(old_dir.name)

            rotated = rotate_service_logs(
                cfg.paths.data_root / "logs",
                max_bytes=cfg.ops.max_log_bytes,
                repo_root=cfg.repo_root,
            )
            status = {
                "project": cfg.project,
                "state": "ok",
                "snapshots": snapshots,
                "pruned": pruned,
                "rotated_logs": rotated,
                "ts": _now_iso(),
            }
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
    label = f"{cfg.ops.launchd_prefix}.backup"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-backup.sh",
        [devkit_bin, "backup", "run", "--repo", str(cfg.repo_root)],
    )
    log_dir, _, _ = backup_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartCalendarInterval": [{"Hour": 3, "Minute": 0}],
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": False,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Online SQLite backup and LaunchAgent log rotation.")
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
    res = run_backup(repo, dry_run=args.dry_run)
    print(json.dumps(res, indent=2))
    return 0 if res.get("state") in ("ok", "dry_run", "busy") else 1
