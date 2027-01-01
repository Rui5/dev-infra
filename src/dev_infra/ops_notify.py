"""Host-level sanitized operational alert relay (macOS Notification Center + external relay)."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
from typing import Any, Callable, Iterator, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra.commit_safety import CLOUD_TOKEN_RE, EMAIL_RE, PRIVATE_KEY_RE, _is_synthetic_email
from dev_infra.fs import read_private, write_new

DEFAULT_CONFIG_PATH = Path.home() / ".config/dev-infra/ops-notify.json"
VALID_SEVERITIES = frozenset({"urgent", "action", "info"})
_SEVERITY_RANK = {"info": 0, "action": 1, "urgent": 2}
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
    if path is None:
        return None
    try:
        present = path.exists() or path.is_symlink()
    except OSError:
        return None
    if not present:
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
    try:
        valid_cmd = (
            cmd_path.is_absolute()
            and not cmd_path.is_symlink()
            and cmd_path.is_file()
            and os.access(cmd_path, os.X_OK)
        )
    except OSError:
        return None
    if not valid_cmd:
        return None
    try:
        timeout = min(15.0, max(1.0, float(raw.get("timeout_seconds", 8))))
    except (TypeError, ValueError):
        timeout = 8.0
    fmt = str(raw.get("format") or "text").strip().lower()
    if fmt not in ("text", "json"):
        fmt = "text"
    thread_raw = raw.get("thread_id")
    thread_id = thread_raw if isinstance(thread_raw, int) and not isinstance(thread_raw, bool) and thread_raw > 0 else None
    min_sev_raw = str(raw.get("external_min_severity") or "info").strip().lower()
    external_min_severity = min_sev_raw if min_sev_raw in VALID_SEVERITIES else "info"
    raw_sources = raw.get("suppress_external_sources") or []
    suppress_sources = (
        sorted({str(item).strip().lower() for item in raw_sources if isinstance(item, str) and str(item).strip()})
        if isinstance(raw_sources, list)
        else []
    )
    raw_dedupe = raw.get("dedupe_window_seconds", 0)
    if isinstance(raw_dedupe, bool):
        dedupe_window_seconds = 0
    else:
        try:
            dedupe_window_seconds = max(0, min(86400, int(raw_dedupe)))
        except (TypeError, ValueError):
            dedupe_window_seconds = 0
    raw_state_path = raw.get("state_path")
    state_path = (
        str(Path(raw_state_path).expanduser())
        if isinstance(raw_state_path, str) and raw_state_path.strip()
        else str(path.parent / "ops-notify-state.json")
    )
    return {
        "enabled": True,
        "channel": channel.strip(),
        "command": str(cmd_path),
        "timeout_seconds": timeout,
        "format": fmt,
        "thread_id": thread_id,
        "quiet_hours_start": str(raw.get("quiet_hours_start") or "23:00"),
        "quiet_hours_end": str(raw.get("quiet_hours_end") or "08:00"),
        "timezone": str(raw.get("timezone") or "America/Los_Angeles"),
        "external_min_severity": external_min_severity,
        "suppress_external_sources": suppress_sources,
        "dedupe_window_seconds": dedupe_window_seconds,
        "state_path": state_path,
        "config_path": str(path),
    }


def _load_dedupe_state(state_path: Path) -> dict[str, float]:
    """Load dedupe timestamps fail-open so a corrupt state file never drops real alerts."""
    try:
        if state_path.is_symlink() or not state_path.is_file():
            return {}
        raw = json.loads(read_private(state_path))
        if not isinstance(raw, dict):
            return {}
        out: dict[str, float] = {}
        for k, v in raw.items():
            if isinstance(k, str) and isinstance(v, (int, float)) and not isinstance(v, bool):
                out[k] = float(v)
        return out
    except Exception:
        return {}


def _save_dedupe_state(state_path: Path, entries: dict[str, float]) -> None:
    """Atomically write 0600 dedupe state; never fail alert delivery on write errors."""
    try:
        if state_path.is_symlink():
            return
        state_path.parent.mkdir(parents=True, exist_ok=True)
        raw = (json.dumps(entries, sort_keys=True) + "\n").encode("utf-8")
        tmp = state_path.parent / f".{state_path.name}.{secrets.token_hex(8)}.tmp"
        write_new(tmp, raw)
        try:
            os.replace(tmp, state_path)
        except BaseException:
            if tmp.exists():
                tmp.unlink()
            raise
    except Exception:
        return


def _scrub_secret_text(text: str) -> str:
    cleaned = PRIVATE_KEY_RE.sub("[REDACTED_KEY]", text)
    cleaned = CLOUD_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)

    def _replace_email(match: re.Match[str]) -> str:
        val = match.group(0)
        return val if _is_synthetic_email(val) else "[REDACTED_EMAIL]"

    return EMAIL_RE.sub(_replace_email, cleaned)


def sanitize_alert_text(text: str, *, max_len: int = 360) -> str:
    """Collapse control characters/newlines and scrub secret/email patterns."""
    cleaned = _WHITESPACE_RE.sub(" ", _scrub_secret_text(str(text or ""))).strip()
    if len(cleaned) > max_len:
        return cleaned[: max(0, max_len - 3)].rstrip() + "..."
    return cleaned


def _in_quiet_hours(
    start_hhmm: str,
    end_hhmm: str,
    tz_name: str,
    *,
    now: Optional[datetime] = None,
) -> bool:
    try:
        tz = ZoneInfo(tz_name)
        sh, sm = (int(x) for x in start_hhmm.split(":"))
        eh, em = (int(x) for x in end_hhmm.split(":"))
    except (ValueError, KeyError, Exception):
        return False
    current = (now or datetime.now(timezone.utc)).astimezone(tz)
    cur_min = current.hour * 60 + current.minute
    s_min, e_min = sh * 60 + sm, eh * 60 + em
    return (s_min <= cur_min < e_min) if s_min <= e_min else (cur_min >= s_min or cur_min < e_min)


def build_structured_payload(
    *,
    project: str,
    source: str,
    message: str,
    severity: str,
    silent: bool,
    url: Optional[str] = None,
    actions: Optional[Sequence[dict[str, Any]]] = None,
    thread_id: Optional[int] = None,
    repo: Optional[str] = None,
    target_kind: Optional[str] = None,
    target_number: Optional[int] = None,
) -> dict[str, Any]:
    """Construct a sanitized structured JSON payload for external relays."""
    safe_actions: list[dict[str, Any]] = []
    for item in actions or ():
        if not isinstance(item, dict):
            continue
        entry: dict[str, Any] = {
            "label": sanitize_alert_text(str(item.get("label") or ""), max_len=32),
            "kind": str(item.get("kind") or "ack").strip(),
        }
        if item.get("body") is not None:
            entry["body"] = sanitize_alert_text(str(item["body"]), max_len=360)
        if item.get("add_labels"):
            entry["add_labels"] = [str(x) for x in item["add_labels"] if isinstance(x, str)]
        if item.get("remove_labels"):
            entry["remove_labels"] = [str(x) for x in item["remove_labels"] if isinstance(x, str)]
        safe_actions.append(entry)

    safe_url = str(url).strip() if isinstance(url, str) and str(url).strip().startswith("https://") else None
    payload: dict[str, Any] = {
        "project": project,
        "source": source,
        "title": f"{project} ({source})" if source else project,
        "message": sanitize_alert_text(message),
        "severity": severity,
        "silent": bool(silent),
        "url": safe_url,
        "actions": safe_actions,
    }
    if thread_id is not None:
        payload["thread_id"] = int(thread_id)
    if repo:
        payload["repo"] = str(repo).strip()
    if target_kind:
        payload["target_kind"] = str(target_kind).strip()
    if target_number is not None:
        payload["target_number"] = int(target_number)
    return payload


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
    now: Optional[datetime] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Emit a sanitized severity-tiered alert to macOS Notification Center and external relay."""
    proj = (project or _SCOPED_PROJECT.get() or "dev-infra").strip()
    sev = severity.strip().lower() if isinstance(severity, str) else "action"
    if sev not in VALID_SEVERITIES:
        sev = "action"

    prefix = f"[{proj}:{source}]" if source else f"[{proj}]"
    body = sanitize_alert_text(f"{prefix} {message}")

    cfg = load_ops_notify_config(config_path)
    if sev == "urgent":
        silent = False
        desktop_effective = desktop
    elif sev == "info":
        silent = True
        desktop_effective = False
    else:
        quiet = _in_quiet_hours(
            (cfg or {}).get("quiet_hours_start", "23:00"),
            (cfg or {}).get("quiet_hours_end", "08:00"),
            (cfg or {}).get("timezone", "America/Los_Angeles"),
            now=now,
        )
        silent = quiet
        desktop_effective = desktop

    result: dict[str, Any] = {
        "project": proj,
        "source": source,
        "severity": sev,
        "silent": silent,
        "message": body,
        "desktop_sent": False,
        "external_sent": False,
        "suppressed_reason": None,
        "channel": None,
    }
    if desktop_effective:
        result["desktop_sent"] = send_macos_notification(title or f"{proj} ({source})", body, runner=runner)

    if cfg is None:
        return result
    result["channel"] = cfg["channel"]
    source_norm = (source or "").strip().lower()
    dedupe_window = int(cfg.get("dedupe_window_seconds") or 0)
    state_file = Path(cfg["state_path"]) if cfg.get("state_path") else None
    current_ts = (now or datetime.now(timezone.utc)).timestamp()
    dedupe_key = hashlib.sha256(
        "|".join(
            (
                proj,
                source_norm,
                sev,
                str(repo or ""),
                str(target_kind or ""),
                str(target_number or ""),
                body.lower(),
            )
        ).encode("utf-8")
    ).hexdigest()[:24]
    entries: dict[str, float] = {}
    if sev != "urgent":
        min_sev = str(cfg.get("external_min_severity") or "info").strip().lower()
        if _SEVERITY_RANK[sev] < _SEVERITY_RANK.get(min_sev, 0):
            result["suppressed_reason"] = "below_min_severity"
            return result
        if source_norm and source_norm in (cfg.get("suppress_external_sources") or ()):
            result["suppressed_reason"] = f"suppressed_source:{source_norm}"
            return result
        if dedupe_window > 0 and state_file is not None:
            entries = _load_dedupe_state(state_file)
            prev_ts = entries.get(dedupe_key)
            if prev_ts is not None and (current_ts - prev_ts) < dedupe_window:
                result["suppressed_reason"] = "deduped"
                return result
    try:
        if cfg["format"] == "json":
            payload = build_structured_payload(
                project=proj,
                source=source,
                message=message,
                severity=sev,
                silent=silent,
                url=url,
                actions=actions,
                thread_id=thread_id if thread_id is not None else cfg.get("thread_id"),
                repo=repo,
                target_kind=target_kind,
                target_number=target_number,
            )
            proc = runner(
                [cfg["command"], body],
                input=json.dumps(payload),
                check=False,
                capture_output=True,
                text=True,
                env=_sanitized_env(),
                timeout=cfg["timeout_seconds"],
            )
        else:
            proc = runner(
                [cfg["command"], body],
                check=False,
                capture_output=True,
                text=True,
                env=_sanitized_env(),
                timeout=cfg["timeout_seconds"],
            )
        result["external_sent"] = proc.returncode == 0
        if result["external_sent"] and sev != "urgent" and dedupe_window > 0 and state_file is not None:
            horizon = max(dedupe_window * 4, 86400)
            pruned = {k: v for k, v in entries.items() if (current_ts - v) < horizon}
            pruned[dedupe_key] = current_ts
            _save_dedupe_state(state_file, pruned)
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
    p_send.add_argument("--severity", choices=sorted(VALID_SEVERITIES), default="action")
    p_send.add_argument("--url", default=None)
    p_send.add_argument("--actions-json", default=None)
    p_send.add_argument("--repo", default=None)
    p_send.add_argument("--target-kind", choices=("pr", "issue"), default=None)
    p_send.add_argument("--target-number", type=int, default=None)
    p_send.add_argument("--thread-id", type=int, default=None)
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
                    "format": cfg["format"] if cfg else None,
                    "external_min_severity": cfg["external_min_severity"] if cfg else None,
                    "suppress_external_sources": cfg["suppress_external_sources"] if cfg else [],
                    "dedupe_window_seconds": cfg["dedupe_window_seconds"] if cfg else 0,
                },
                indent=2,
            )
        )
        return 0

    actions = json.loads(args.actions_json) if args.actions_json else None
    res = send_ops_notification(
        args.message,
        project=args.project,
        source=args.source,
        severity=args.severity,
        url=args.url,
        actions=actions,
        repo=args.repo,
        target_kind=args.target_kind,
        target_number=args.target_number,
        thread_id=args.thread_id,
        config_path=cfg_path,
        desktop=not args.no_desktop,
    )
    print(json.dumps(res, indent=2))
    return 0
