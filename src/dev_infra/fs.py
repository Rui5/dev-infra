"""Hardened owner-only filesystem, locking, and LaunchAgent primitives (stdlib-only)."""

from __future__ import annotations

from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import plistlib
import secrets
import shlex
import stat
from typing import Any, Iterator, Optional, Sequence


class StorageError(ValueError):
    """Raised when an operational state path violates owner-only or non-symlink invariants."""


class LockBusy(ValueError):
    """Raised when a non-blocking exclusive or shared lock is already held."""


def sync_directory(directory: Path) -> None:
    """Best-effort fsync of a directory descriptor after rename/create."""
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def external_path(path: Path, *, repo_root: Optional[Path] = None) -> Path:
    """Validate that a private runtime/data path is outside Git repos and free of symlinks."""
    resolved_input = Path(path).expanduser().absolute()
    if resolved_input.is_symlink():
        raise StorageError(f"Storage path must not be a symlink: {resolved_input}")
    # Check existing ancestor chain for symlinks when target may not exist yet.
    probe = resolved_input
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    if probe.exists() and probe.resolve() != probe:
        raise StorageError(f"Storage path must not traverse symlinks: {resolved_input}")
    if repo_root is not None:
        repo_res = Path(repo_root).resolve()
        if resolved_input == repo_res or repo_res in resolved_input.parents:
            raise StorageError(f"Storage path must remain outside repo {repo_res}")
    if any((parent / ".git").exists() for parent in (resolved_input, *resolved_input.parents)):
        raise StorageError(f"Storage path must remain outside Git repositories: {resolved_input}")
    return resolved_input


def private_directory(path: Path, *, repo_root: Optional[Path] = None) -> Path:
    """Create (0700) and validate an owner-only external directory."""
    target = external_path(path, repo_root=repo_root)
    missing: list[Path] = []
    parent = target
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)
        sync_directory(directory.parent)
    info = target.lstat()
    if not stat.S_ISDIR(info.st_mode) or (info.st_mode & 0o077):
        raise StorageError(f"Storage directory must be owner-only (0700): {target}")
    return target


def private_file(path: Path) -> None:
    """Verify an existing file is a regular, non-symlink, single-link, owner-only file."""
    target = Path(path)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked private file: {target}")
    info = target.stat()
    if not stat.S_ISREG(info.st_mode) or (info.st_mode & 0o077) or info.st_nlink != 1:
        raise StorageError(f"Private file must be regular and owner-only (0600): {target}")


def read_private(path: Path) -> bytes:
    """Validate and read a private owner-only file without following symlinks."""
    target = Path(path)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked private file: {target}")
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        raise StorageError(f"Failed to open private file safely: {target}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or (info.st_mode & 0o077) or info.st_nlink != 1:
            raise StorageError(f"Private file must be regular and owner-only (0600): {target}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read()
    finally:
        if fd >= 0:
            os.close(fd)


def write_new(path: Path, data: bytes) -> None:
    """Create a brand-new 0600 file exclusively without following symlinks."""
    target = Path(path)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            fd = -1
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if fd >= 0:
            os.close(fd)
    sync_directory(target.parent)


def atomic_private_json(path: Path, payload: Any, *, repo_root: Optional[Path] = None) -> Path:
    """Atomically write a 0600 JSON file inside an owner-only parent directory."""
    target = Path(path)
    private_directory(target.parent, repo_root=repo_root)
    if target.is_symlink():
        raise StorageError(f"Refusing to overwrite symlinked JSON file: {target}")
    raw = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    write_new(tmp, raw)
    try:
        os.replace(tmp, target)
        sync_directory(target.parent)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    return target


def secure_service_log(path: Path, *, repo_root: Optional[Path] = None) -> Path:
    """Ensure a service log file exists with 0600 permissions inside a private directory."""
    target = Path(path)
    private_directory(target.parent, repo_root=repo_root)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked log file: {target}")
    if not target.exists():
        write_new(target, b"")
    else:
        private_file(target)
    return target


@contextmanager
def exclusive_lock(lock_path: Path, *, repo_root: Optional[Path] = None) -> Iterator[None]:
    """Acquire a non-blocking exclusive flock on a private 0600 lock file."""
    target = Path(lock_path)
    private_directory(target.parent, repo_root=repo_root)
    fd = os.open(target, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        private_file(target)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy(f"Lock already held: {target}") from None
        yield
    finally:
        os.close(fd)


@contextmanager
def shared_lock_if_exists(lock_path: Path) -> Iterator[None]:
    """Acquire a non-blocking shared flock when lock_path exists, raising LockBusy if held exclusively."""
    target = Path(lock_path)
    if not target.exists() and not target.is_symlink():
        yield
        return
    private_file(target)
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy(f"Exclusive lock currently held: {target}") from None
        yield
    finally:
        os.close(fd)


def is_lock_held(lock_path: Path) -> bool:
    """Return True if an exclusive flock is currently held on lock_path."""
    target = Path(lock_path)
    if not target.exists() or target.is_symlink():
        return False
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            fcntl.flock(fd, fcntl.LOCK_UN)
            return False
        except BlockingIOError:
            return True
    finally:
        os.close(fd)


def write_exec_wrapper(wrapper_path: Path, command: Sequence[str]) -> Path:
    """Atomically write an owner-writable 0755 shell exec wrapper for LaunchAgents."""
    target = Path(wrapper_path).expanduser()
    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked wrapper path: {target}")
    quoted = " ".join(shlex.quote(str(part)) for part in command)
    payload = (
        "#!/bin/sh\n"
        'export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"\n'
        f'exec {quoted} "$@"\n'
    ).encode("utf-8")
    tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o755)
    try:
        os.fchmod(fd, 0o755)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    return target


def write_launch_agent_plist(plist_path: Path, payload: dict[str, Any]) -> Path:
    """Atomically write a macOS LaunchAgent plist file (0644)."""
    target = Path(plist_path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink():
        raise StorageError(f"Refusing symlinked plist path: {target}")
    raw = plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)
    tmp = target.parent / f".{target.name}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        if tmp.exists():
            tmp.unlink()
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    return target
