"""Host-level sanitized operational alert relay (macOS Notification Center + external relay)."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Iterator, Optional, Sequence

from dev_infra.fs import read_private

DEFAULT_CONFIG_PATH = Path.home() / ".config/dev-infra/ops-notify.json"
_SAFE_ENV_KEYS = ("HOME", "PATH", "LANG", "LC_ALL", "TMPDIR")
_DEFAULT_PATH = "/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin"
_WHITESPACE_RE = re.compile(r"\s+")

_SCOPED_CONFIG: ContextVar[Optional[Path]] = ContextVar("dev_infra_ops_notify_cfg", default=None)
_SCOPED_PROJECT: ContextVar[str] = ContextVar("dev_infra_ops_notify_project", default="")


@contextmanager
def scoped_notify_context(
    *,
    config_path: Optional[Path] = None,
    project: str = "",
) -> Iterator[None]:
    """Bind an explicit ops-notify config path and project prefix for nested alert calls."""
    cfg_token = _SCOPED_CONFIG.set(Path(config_path) if config_path is not None else None)
    proj_token = _SCOPED_PROJECT.set(project.strip())
    try:
        yield
    finally:
        _SCOPED_PROJECT.reset(proj_token)
        _SCOPED_CONFIG.reset(cfg_token)


def resolve_config_path(explicit: Optional[Path] = None) -> Optional[Path]:
    """Resolve host-level ops-notify.json path, honoring disable flags and scoped overrides."""
    if os.environ.get("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY") == "1":
        return None
    if explicit is not None:
        return Path(explicit).expanduser()
    scoped = _SCOPED_CONFIG.get()
    if scoped is not None:
        return scoped
    env_cfg = os.environ.get("DEV_INFRA_OPS_NOTIFY_CONFIG", "").strip()
    if env_cfg:
        return Path(env_cfg).expanduser()
    return DEFAULT_CONFIG_PATH


def load_ops_notify_config(explicit: Optional[Path] = None) -> Optional[dict[str, Any]]:
    """Load and validate host-level 0600 ops-notify.json; return None if disabled or invalid."""
    path = resolve_config_path(explicit)
    if path is None or (not path.exists() and not path.is_symlink()):
        return None
    try:
        raw = json.loads(read_private(path))
    except (OSError, ValueError, TypeError):
        return None
    if not isinstance(raw, dict) or raw.get("enabled") is not True:
        return None
    channel = raw.get("channel")
    command = raw.get("command")
    if not isinstance(channel, str) or not channel.strip():
        return None
    if not isinstance(command, str) or not command.strip():
        return None
    cmd_path = Path(command).expanduser()
    if (
        not cmd_path.is_absolute()
        or cmd_path.is_symlink()
        or not cmd_path.is_file()
        or not os.access(cmd_path, os.X_OK)
    ):
        return None
    try:
        timeout = min(15.0, max(1.0, float(raw.get("timeout_seconds", 8))))
    except (TypeError, ValueError):
        timeout = 8.0
    return {
        "enabled": True,
        "channel": channel.strip(),
        "command": str(cmd_path),
        "timeout_seconds": timeout,
        "config_path": str(path),
    }


def sanitize_alert_text(text: str, *, max_len: int = 360) -> str:
    """Collapse control characters/newlines into bounded single-line generic text."""
    cleaned = _WHITESPACE_RE.sub(" ", str(text or "")).strip()
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def _sanitized_env() -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env.setdefault("PATH", _DEFAULT_PATH)
    return env


def send_macos_notification(
    title: str,
    message: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> bool:
    """Best-effort macOS desktop notification via osascript."""
    if sys.platform != "darwin" or os.environ.get("DEV_INFRA_DISABLE_DESKTOP_NOTIFY") == "1":
        return False
    safe_title = sanitize_alert_text(title, max_len=80).replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = sanitize_alert_text(message, max_len=240).replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{safe_msg}" with title "{safe_title}"'
    try:
        proc = runner(
            ["/usr/bin/osascript", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def send_ops_notification(
    message: str,
    *,
    project: Optional[str] = None,
    source: str = "ops",
    title: Optional[str] = None,
    config_path: Optional[Path] = None,
    desktop: bool = True,
    severity: str = "action",
    url: Optional[str] = None,
    actions: Optional[Sequence[dict[str, Any]]] = None,
    thread_id: Optional[int] = None,
    repo: Optional[str] = None,
    target_kind: Optional[str] = None,
    target_number: Optional[int] = None,
    now: Optional[Any] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Emit a sanitized alert to macOS Notification Center and any enabled external relay."""
    proj = (project or _SCOPED_PROJECT.get() or "dev-infra").strip()
    prefix = f"[{proj}:{source}]" if source else f"[{proj}]"
    body = sanitize_alert_text(f"{prefix} {message}")
    result: dict[str, Any] = {
        "project": proj,
        "source": source,
        "message": body,
        "desktop_sent": False,
        "external_sent": False,
        "channel": None,
    }
    if desktop:
        result["desktop_sent"] = send_macos_notification(title or f"{proj} ({source})", body, runner=runner)

    cfg = load_ops_notify_config(config_path)
    if cfg is None:
        return result
    result["channel"] = cfg["channel"]
    try:
        proc = runner(
            [cfg["command"], body],
            check=False,
            capture_output=True,
            text=True,
            env=_sanitized_env(),
            timeout=cfg["timeout_seconds"],
        )
        result["external_sent"] = proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        result["external_sent"] = False
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect or send host-level sanitized ops notifications.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_status = sub.add_parser("status", help="Show sanitized ops-notify configuration status")
    p_status.add_argument("--config", default=None)
    p_send = sub.add_parser("send", help="Send a sanitized ops notification")
    p_send.add_argument("message", help="Generic operational message (no secrets or private data)")
    p_send.add_argument("--project", default="dev-infra")
    p_send.add_argument("--source", default="manual")
    p_send.add_argument("--config", default=None)
    p_send.add_argument("--no-desktop", action="store_true")
    args = parser.parse_args(argv)

    cfg_path = Path(args.config).expanduser() if args.config else None
    if args.cmd == "status":
        resolved = resolve_config_path(cfg_path)
        cfg = load_ops_notify_config(cfg_path)
        print(
            json.dumps(
                {
                    "config_path": str(resolved) if resolved else None,
                    "enabled": cfg is not None,
                    "channel": cfg["channel"] if cfg else None,
                },
                indent=2,
            )
        )
        return 0

    res = send_ops_notification(
        args.message,
        project=args.project,
        source=args.source,
        config_path=cfg_path,
        desktop=not args.no_desktop,
    )
    print(json.dumps(res, indent=2))
    return 0
