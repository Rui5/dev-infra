"""Global Hybrid 3-Stage Proceed Evaluator for Antigravity (agy) conversations.

Stage 0: Deterministic kill-switches, recursion guard, hard owner-boundary
         patterns, hard-blocked command denylist, and question pre-filter.
Stage 1: Zero-output-token Gemini Decisions API (gemini-decision-2) gate.
Stage 2: Parallel read-only multi-model `agy -p` consensus panel.

Always fails safe to the human owner on timeout, API error, commit-safety
violation, low confidence, disagreement, or any `needs_human` veto.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra import decisions
from dev_infra.commit_safety import scan_content
from dev_infra.ship_pr import is_safe_for_review_ship_pr
from dev_infra.config import (
    ProceedConfig,
    DecisionsConfig,
    ProjectConfig,
    find_repo_root,
    load_proceed_config,
)

_TRUE_ENV = frozenset({"1", "true", "yes", "on"})
_FALSE_ENV = frozenset({"0", "false", "no", "off"})

_OWNER_BOUNDARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git_push", re.compile(r"\bgit\s+push\b|\bforce[\s-]push\b", re.IGNORECASE)),
    ("merge_main", re.compile(r"\bmerge\s+(?:into|to)\s+[`'\"]?main\b", re.IGNORECASE)),
    ("ship_or_land", re.compile(r"\b(?:ship-pr|land-branch)\b|(?<![A-Za-z0-9_])/(?:ship|approve-design)\b", re.IGNORECASE)),
    (
        "review_packet_gate",
        re.compile(
            r"\b(?:5-line\s+)?review\s+packet\b|\bwaiting\s+for\s+owner\s+approval\b"
            r"|\bawaiting\s+your\s+approval\b|\bexplicit\s+owner\s+approval\b",
            re.IGNORECASE,
        ),
    ),
    (
        "live_service",
        re.compile(
            r"\blaunchctl\b|\b(?:restart|reload)\s+(?:the\s+)?(?:live|production)\s+(?:service|daemon|server|app)\b"
            r"|\breboot\b|\bshutdown\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_ops",
        re.compile(
            r"\bsudo\b|\brm\s+-rf\b|\bdrop\s+table\b|\btruncate\s+table\b"
            r"|\bdelete\s+database\b|\bwipe\s+data\b|\bdestructive\s+migration\b",
            re.IGNORECASE,
        ),
    ),
    (
        "billing_or_paid",
        re.compile(
            r"\bbilling\b|\bpaid\s+api\b|\bcredit\s+card\b|\bpayment\b|\bsubscription\b|\bupgrade\s+plan\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credentials_or_secrets",
        re.compile(
            r"\bapi[\s_]key\b|\bprivate\s+key\b|\bsecret\s+key\b|\bpassword\b|\bcredentials?\b"
            r"|(?<![A-Za-z0-9_])\.(?:env|ssh)(?![A-Za-z0-9_])|\bkeychain\b",
            re.IGNORECASE,
        ),
    ),
    (
        "explicit_pause",
        re.compile(
            r"\bask\s+me\s+before\b|\bwait\s+for\s+my\s+approval\b|\bdo\s+not\s+proceed\s+without\s+asking\b"
            r"|\bpresent\s+the\s+plan\s+and\s+stop\b|\bshow\s+me\s+the\s+plan\s+first\b"
            r"|\blet\s+me\s+review\s+before\b|\bpause\s+before\b",
            re.IGNORECASE,
        ),
    ),
)

_EXPLICIT_PAUSE_RE = _OWNER_BOUNDARY_PATTERNS[-1][1]

_QUESTION_PHRASES: tuple[str, ...] = (
    "would you like",
    "do you want",
    "should i",
    "shall i",
    "which option",
    "please confirm",
    "let me know",
    "how would you like",
    "proceed with",
    "waiting for your",
    "before i proceed",
    "which approach",
    "want me to",
)

_DEFAULT_SENSITIVE_SEGMENTS: tuple[str, ...] = (
    ".ssh",
    ".gnupg",
    ".aws",
    ".env",
    "gemini-decisions.json",
    "ops-notify.json",
    "keychain",
    "credentials",
)

_HARD_BLOCKED_BINS: frozenset[str] = frozenset(
    {
        "sudo",
        "su",
        "doas",
        "rm",
        "rmdir",
        "unlink",
        "shred",
        "dd",
        "mkfs",
        "diskutil",
        "launchctl",
        "kill",
        "killall",
        "pkill",
        "shutdown",
        "reboot",
        "chmod",
        "chown",
        "chflags",
        "scutil",
        "networksetup",
        "csrutil",
        "crontab",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "nc",
        "ncat",
        "socat",
        "telnet",
        "ftp",
        "eval",
        "osascript",
        "security",
        "defaults",
    }
)

_SHELL_WRAPPERS: frozenset[str] = frozenset({"env", "command", "builtin", "noglob", "time", "exec", "nohup"})
_DOWNLOAD_BINS: frozenset[str] = frozenset({"curl", "wget"})
_SCRIPT_INTERPRETERS: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh", "python", "python3", "perl", "ruby"})

_HARD_BLOCKED_GIT_SUBS: frozenset[str] = frozenset(
    {"push", "merge", "reset", "clean", "remote", "config", "gc", "filter-branch", "filter-repo", "submodule"}
)
_PRIMARY_MUTATING_GIT_SUBS: frozenset[str] = frozenset(
    {
        "checkout",
        "switch",
        "commit",
        "add",
        "rm",
        "mv",
        "rebase",
        "cherry-pick",
        "stash",
        "apply",
        "am",
        "restore",
        "revert",
    }
)
_GIT_BRANCH_MUTATING: frozenset[str] = frozenset({"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"})
_GIT_TAG_MUTATING: frozenset[str] = frozenset({"-d", "--delete", "-f", "-a", "-s"})
_GIT_VALUE_FLAGS: frozenset[str] = frozenset({"-C", "--work-tree", "--git-dir", "-c", "--namespace", "--config-env"})

_SAFE_GH_READ: dict[str, frozenset[str]] = {
    "pr": frozenset({"list", "view", "status", "checks", "diff"}),
    "issue": frozenset({"list", "view", "status"}),
    "run": frozenset({"list", "view"}),
}

_MUTATING_DEVKIT_FLAGS: frozenset[str] = frozenset(
    {
        "--apply",
        "--push",
        "--load",
        "--unload",
        "--open-pr",
        "--sync-labels",
        "--overwrite",
        "--register",
        "--install-hook",
    }
)
_MUTATING_DEVKIT_SUBS: frozenset[str] = frozenset(
    {"ship-pr", "land-branch", "live-checkout", "deploy-watcher", "backup", "autopilot", "ops-notify"}
)

_PROTECTED_REDIRECT_PREFIXES: tuple[str, ...] = (
    "/etc",
    "/usr",
    "/library",
    "/system",
    "/bin",
    "/sbin",
    "/var/root",
)
_FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_ALLOWED_STOP_REASONS = frozenset({"NO_TOOL_CALL", None, ""})
_PANEL_SETTINGS_JSON = json.dumps(
    {"toolPermission": "strict", "enableTerminalSandbox": True, "allowNonWorkspaceAccess": False},
    separators=(",", ":"),
)
_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_REDIRECT_OP_RE = re.compile(r"(?:\d*|&)>>?|\s\|\s*tee\b")
_ANSWER_KEY_RE = re.compile(r"[^a-z0-9_]+")

_ASK_QUESTION_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["auto_proceed", "needs_human"]},
            "selections": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "question_index": {"type": "integer"},
                        "selected_options": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["question_index", "selected_options"],
                },
            },
            "rationale": {"type": "string"},
        },
        "required": ["verdict", "selections", "rationale"],
    },
    separators=(",", ":"),
)

_STOP_QUESTION_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["auto_proceed", "needs_human", "not_a_question"]},
            "answer_key": {"type": "string"},
            "answer_text": {"type": "string"},
            "rationale": {"type": "string"},
        },
        "required": ["verdict", "answer_key", "answer_text", "rationale"],
    },
    separators=(",", ":"),
)

_COMMAND_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["allow", "ask"]},
            "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
            "rationale": {"type": "string"},
        },
        "required": ["verdict", "risk_level", "rationale"],
    },
    separators=(",", ":"),
)


def _current_depth() -> int:
    raw = os.environ.get("DEVKIT_PROCEED_DEPTH", "").strip()
    if not raw:
        return 0
    try:
        return max(0, int(raw))
    except ValueError:
        return 0


def _is_recursion_active() -> bool:
    active = os.environ.get("DEVKIT_PROCEED_ACTIVE", "").strip().lower()
    if active in ("1", "true", "yes"):
        return True
    raw_depth = os.environ.get("DEVKIT_PROCEED_DEPTH", "").strip()
    if raw_depth:
        try:
            if int(raw_depth) >= 1:
                return True
        except ValueError:
            return True
    return False


def is_proceed_disabled() -> tuple[bool, str]:
    """Return (True, reason) if recursion guard or kill-switch disables `proceed`."""
    if _is_recursion_active():
        return True, "recursion_guard"

    switch = os.environ.get("DEVKIT_PROCEED", "").strip().lower()
    if switch in _FALSE_ENV:
        return True, "disabled_by_env"
    legacy_disable = os.environ.get("DEV_INFRA_DISABLE_PROCEED", "").strip().lower()
    if legacy_disable in ("1", "true", "yes"):
        return True, "disabled_by_env"
    return False, ""


def resolve_agy_bin(explicit: Optional[str] = None) -> Optional[str]:
    """Locate the `agy` binary even when sandbox PATH omits ~/.local/bin or /opt/homebrew/bin."""
    if explicit is not None:
        cleaned = explicit.strip()
        return cleaned or None
    found = shutil.which("agy")
    if found:
        return found
    for candidate in (
        Path.home() / ".local/bin/agy",
        Path("/opt/homebrew/bin/agy"),
        Path("/usr/local/bin/agy"),
    ):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def _sanitized_panel_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["DEVKIT_PROCEED_ACTIVE"] = "1"
    env["DEVKIT_PROCEED_DEPTH"] = str(_current_depth() + 1)
    return env


def has_explicit_pause_request(text: str) -> Optional[str]:
    """Return 'explicit_pause' when the user explicitly asks to pause/review before proceeding."""
    if not text:
        return None
    if _EXPLICIT_PAUSE_RE.search(text):
        return "explicit_pause"
    return None


def has_hard_owner_boundary_text(text: str) -> Optional[str]:
    """Return the matched hard owner-boundary rule name, or None if clean."""
    if not text:
        return None
    for name, pattern in _OWNER_BOUNDARY_PATTERNS:
        if pattern.search(text):
            return name
    return None


def _split_shell_segments_with_ops(command: str) -> Optional[list[tuple[list[str], str]]]:
    """Split shell command into (tokens, trailing_operator) tuples; return None on bad quoting."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|<>()\n")
        lexer.whitespace_split = True
        raw_tokens = list(lexer)
    except ValueError:
        return None
    segments: list[tuple[list[str], str]] = []
    cur: list[str] = []
    for tok in raw_tokens:
        if tok and all(ch in ";&|\n" for ch in tok):
            if cur:
                segments.append((cur, tok))
                cur = []
            elif segments:
                prev_toks, prev_op = segments[-1]
                segments[-1] = (prev_toks, prev_op + tok)
        else:
            cur.append(tok)
    if cur:
        segments.append((cur, ""))
    return segments


def _extract_git_subcommand(tokens: list[str]) -> tuple[Optional[str], list[str]]:
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _GIT_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            idx += 1
            continue
        if tok.startswith(("--work-tree=", "--git-dir=", "--namespace=", "--config-env=")):
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok, tokens[idx + 1 :]
    return None, []


def _is_unsafe_redirect_target(target: str, *, cwd: Optional[Path]) -> bool:
    cleaned = target.strip().strip("'\"")
    if not cleaned or cleaned == "/dev/null":
        return False
    low = cleaned.lower()
    if cleaned.startswith("~") or low.startswith("$home"):
        return True
    if any(low == p or low.startswith(p + "/") for p in _PROTECTED_REDIRECT_PREFIXES):
        return True
    if "/.gemini/" in low or low.endswith("/.gemini") or "/.config/" in low or low.endswith("/.config"):
        return True
    if cleaned.startswith("/"):
        if cwd is None:
            return True
        try:
            resolved_target = Path(cleaned).resolve()
            resolved_cwd = cwd.expanduser().resolve()
            if not resolved_target.is_relative_to(resolved_cwd):
                return True
        except (OSError, ValueError):
            return True
    return False


def _touches_sensitive_text(tokens: list[str], sensitive_segments: Sequence[str]) -> bool:
    sens_low = {s.lower() for s in sensitive_segments if s}
    for tok in tokens:
        if tok in ("<", ">", ">>", "1>", "2>", "&>", "1>>", "2>>", "&>>"):
            continue
        norm = tok.replace("\\", "/")
        parts = [p.lower() for p in Path(norm).parts if p not in ("", "/")]
        if any(p in sens_low for p in parts):
            return True
        low = norm.lower()
        for seg in sens_low:
            if seg in low:
                return True
    return False


def _strip_wrappers_and_env(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if _ENV_ASSIGN_RE.fullmatch(tok):
            idx += 1
            continue
        base = Path(tok).name
        if base in _SHELL_WRAPPERS:
            idx += 1
            while idx < len(tokens) and (tokens[idx].startswith("-") or _ENV_ASSIGN_RE.fullmatch(tokens[idx])):
                idx += 1
            continue
        break
    return tokens[idx:]


def is_hard_blocked_command(
    command: str,
    *,
    cfg: Optional[ProjectConfig] = None,
    in_worktree: bool = False,
    cwd: Optional[Path] = None,
) -> tuple[bool, str]:
    """Non-overridable Stage 0 denylist blocking unsafe commands from proceed evaluation."""
    text = str(command or "").strip()
    if not text:
        return True, "Empty command"

    segments = _split_shell_segments_with_ops(text)
    if segments is None or not segments:
        return True, "Malformed shell quoting"

    sensitive = set(_DEFAULT_SENSITIVE_SEGMENTS)
    if cfg is not None:
        sensitive.update(cfg.guards.sensitive_path_segments)

    flat_tokens = [tok for seg, _ in segments for tok in seg]
    if _touches_sensitive_text(flat_tokens, tuple(sensitive)):
        return True, "Command references a sensitive path segment"

    primary_protected = bool(cfg is not None and cfg.guards.protect_main_checkout and not in_worktree)
    if primary_protected and _REDIRECT_OP_RE.search(text):
        return True, "Shell redirection in protected primary checkout requires approval"

    saw_download = False
    for seg_idx, (raw_seg, op) in enumerate(segments):
        # Check redirection targets in this segment.
        for i, tok in enumerate(raw_seg):
            if tok in (">", ">>", "1>", "2>", "&>", "1>>", "2>>", "&>>"):
                if i + 1 >= len(raw_seg) or _is_unsafe_redirect_target(raw_seg[i + 1], cwd=cwd):
                    return True, f"Unsafe redirection target: {raw_seg[i + 1] if i + 1 < len(raw_seg) else '<missing>'}"
            elif any(tok.startswith(pfx) and len(tok) > len(pfx) for pfx in ("1>>", "2>>", "&>>", ">>", "1>", "2>", "&>", ">")):
                for pfx in ("1>>", "2>>", "&>>", ">>", "1>", "2>", "&>", ">"):
                    if tok.startswith(pfx):
                        tgt = tok[len(pfx) :]
                        if _is_unsafe_redirect_target(tgt, cwd=cwd):
                            return True, f"Unsafe redirection target: {tgt}"
                        break

        # Strip redirection operator+target pairs for command analysis.
        clean_seg: list[str] = []
        skip_next = False
        for tok in raw_seg:
            if skip_next:
                skip_next = False
                continue
            if tok in (">", ">>", "1>", "2>", "&>", "1>>", "2>>", "&>>", "<", "<<"):
                skip_next = True
                continue
            if tok.startswith((">", "<", "1>", "2>", "&>")):
                continue
            clean_seg.append(tok)

        tokens = _strip_wrappers_and_env(clean_seg)
        if not tokens:
            continue
        head = Path(tokens[0]).name

        if head in _HARD_BLOCKED_BINS:
            return True, f"Blocked binary '{head}' requires explicit owner approval"

        if head == "xargs" and len(tokens) >= 2:
            for arg in tokens[1:]:
                if arg.startswith("-"):
                    continue
                if Path(arg).name in _HARD_BLOCKED_BINS:
                    return True, f"Blocked xargs target '{Path(arg).name}' requires approval"
                break

        if head == "tee":
            for arg in tokens[1:]:
                if arg.startswith("-"):
                    continue
                if _is_unsafe_redirect_target(arg, cwd=cwd):
                    return True, f"Unsafe tee target: {arg}"

        if head in _DOWNLOAD_BINS:
            saw_download = True
        if saw_download and head in _SCRIPT_INTERPRETERS:
            # Check if previous segment piped into this interpreter.
            if seg_idx > 0 and "|" in segments[seg_idx - 1][1]:
                return True, "Remote download piped to interpreter requires explicit approval"

        if head in ("sh", "bash", "zsh", "dash", "ksh"):
            for idx, arg in enumerate(tokens[1:], start=1):
                if arg == "-c" and idx + 1 < len(tokens) and _URL_RE.search(tokens[idx + 1]):
                    return True, "Shell -c referencing remote URL requires explicit approval"

        if head == "git":
            sub, rest = _extract_git_subcommand(tokens)
            if sub in _HARD_BLOCKED_GIT_SUBS:
                return True, f"Blocked git {sub} requires explicit owner approval"
            if sub == "branch" and any(a in _GIT_BRANCH_MUTATING for a in rest):
                return True, "Mutating git branch flags require explicit owner approval"
            if sub == "tag" and any(a in _GIT_TAG_MUTATING for a in rest):
                return True, "Mutating git tag flags require explicit owner approval"
            if sub == "rebase" and any(a in ("--exec", "-x") for a in rest):
                return True, "git rebase --exec requires explicit owner approval"
            if sub == "worktree" and rest and rest[0] in ("remove", "prune"):
                return True, f"git worktree {rest[0]} requires explicit owner approval"
            if primary_protected and sub in _PRIMARY_MUTATING_GIT_SUBS:
                return True, f"Mutating git {sub} in protected primary checkout requires approval"

        if head == "gh":
            if not (len(tokens) >= 3 and tokens[1] in _SAFE_GH_READ and tokens[2] in _SAFE_GH_READ[tokens[1]]):
                return True, "Mutating gh command requires explicit owner approval"

        devkit_args: Optional[list[str]] = None
        if head == "devkit":
            devkit_args = tokens[1:]
        elif head in ("python3", "python") and len(tokens) >= 2 and Path(tokens[1]).name == "devkit":
            devkit_args = tokens[2:]
        if devkit_args is not None:
            if any(flag in _MUTATING_DEVKIT_FLAGS for flag in devkit_args):
                return True, "Mutating devkit flag requires explicit owner approval"
            if devkit_args and devkit_args[0] in _MUTATING_DEVKIT_SUBS:
                is_ro = "--dry-run" in devkit_args or (len(devkit_args) >= 2 and devkit_args[1] == "status")
                is_for_review = (
                    in_worktree
                    and cfg is not None
                    and cfg.guards.allow_for_review_handoff
                    and is_safe_for_review_ship_pr(devkit_args)
                )
                if not is_ro and not is_for_review:
                    return True, f"Mutating devkit {devkit_args[0]} requires explicit owner approval"

        if op and "|" not in op:
            saw_download = False

    return False, ""


def looks_like_question(assistant_text: str) -> bool:
    """Fast Stage 0 pre-filter: True only when assistant tail asks a non-boundary question."""
    text = str(assistant_text or "").strip()
    if not text:
        return False
    stripped = _FENCED_CODE_RE.sub("", text).strip()
    tail = stripped[-1200:]
    if not tail:
        return False
    if has_hard_owner_boundary_text(tail) is not None:
        return False
    if "?" in tail[-600:]:
        return True
    low_tail = tail[-800:].lower()
    return any(phrase in low_tail for phrase in _QUESTION_PHRASES)


def _read_full_step_content(transcript_path: Path, step_index: Any) -> Optional[str]:
    full_path = transcript_path.with_name("transcript_full.jsonl")
    if not full_path.is_file() or step_index is None:
        return None
    try:
        with full_path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item, dict) and item.get("step_index") == step_index:
                    content = item.get("content")
                    return content if isinstance(content, str) else None
    except OSError:
        return None
    return None


def _resolve_step_content(transcript_path: Path, step: dict[str, Any]) -> str:
    content = step.get("content")
    text = content if isinstance(content, str) else ""
    truncated = step.get("truncated_fields")
    if isinstance(truncated, list) and "content" in truncated:
        full_text = _read_full_step_content(transcript_path, step.get("step_index"))
        if full_text is not None:
            return full_text
    return text


def extract_transcript_context(transcript_path: Optional[str], *, max_chars: int = 12000) -> dict[str, str]:
    """Read transcript.jsonl (with transcript_full.jsonl fallback for truncated content)."""
    if not transcript_path:
        return {"last_assistant_text": "", "recent_context": ""}
    path = Path(transcript_path).expanduser()
    if not path.is_file():
        return {"last_assistant_text": "", "recent_context": ""}
    steps: list[dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    steps.append(obj)
    except OSError:
        return {"last_assistant_text": "", "recent_context": ""}

    # Prefer latest PLANNER_RESPONSE with non-empty content and no tool_calls.
    last_assistant = ""
    fallback_assistant = ""
    for step in reversed(steps):
        if step.get("type") != "PLANNER_RESPONSE":
            continue
        content = step.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        if not fallback_assistant:
            fallback_assistant = _resolve_step_content(path, step)
        if not step.get("tool_calls"):
            last_assistant = _resolve_step_content(path, step)
            break
    if not last_assistant:
        last_assistant = fallback_assistant

    dialogue: list[tuple[str, dict[str, Any]]] = []
    for step in steps:
        stype = step.get("type")
        if stype not in ("USER_INPUT", "PLANNER_RESPONSE"):
            continue
        raw_content = step.get("content")
        if not isinstance(raw_content, str) or not raw_content.strip():
            continue
        dialogue.append((stype, step))
    recent_parts: list[str] = []
    for stype, step in dialogue[-6:]:
        label = "USER" if stype == "USER_INPUT" else "ASSISTANT"
        text = _resolve_step_content(path, step).strip()
        if len(text) > 3000:
            text = text[:1000] + "\n...[truncated]...\n" + text[-1900:]
        recent_parts.append(f"{label}: {text}")
    recent_context = "\n\n".join(recent_parts)
    if len(recent_context) > max_chars:
        recent_context = recent_context[-max_chars:]
    return {"last_assistant_text": last_assistant, "recent_context": recent_context}


def load_project_context(cwd: Optional[Path]) -> str:
    """Load bounded PRD/DECISIONS/AGENTS context snippets if cwd is inside a git repo."""
    if cwd is None:
        return ""
    repo = find_repo_root(cwd)
    if repo is None:
        return ""
    parts: list[str] = []
    for rel in ("docs/PRD.md", "docs/DECISIONS.md", "AGENTS.md"):
        doc = repo / rel
        if doc.is_file():
            try:
                snippet = doc.read_text(encoding="utf-8", errors="replace")[:2500].strip()
            except OSError:
                continue
            if snippet:
                parts.append(f"## {rel}\n{snippet}")
    return "\n\n".join(parts)


def _is_content_safe(text: str, cfg: Optional[ProjectConfig]) -> bool:
    findings = scan_content("<proceed>", text.encode("utf-8"), cfg=cfg, check_path_allowlist=False)
    return not findings


def _state_dir() -> Path:
    raw = os.environ.get("DEVKIT_PROCEED_STATE_DIR", "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / ".config/dev-infra/proceed_state"


def _conv_state_path(conversation_id: Optional[str]) -> Optional[Path]:
    conv = str(conversation_id or "").strip()
    if not conv:
        return None
    safe_id = re.sub(r"[^A-Za-z0-9._-]+", "_", conv)[:64] or "unknown"
    return _state_dir() / f"{safe_id}.json"


def _artifact_state_path(artifact_dir: Optional[str]) -> Optional[Path]:
    raw = str(artifact_dir or "").strip()
    if not raw:
        return None
    return Path(raw).expanduser() / "scratch/.proceed_state.json"


def _state_file_path(payload: dict[str, Any]) -> Path:
    art_path = _artifact_state_path(payload.get("artifactDirectoryPath"))
    if art_path is not None:
        return art_path
    conv_path = _conv_state_path(payload.get("conversationId"))
    if conv_path is not None:
        return conv_path
    return _state_dir() / "unknown.json"


def _read_state_dict(state_path: Optional[Path]) -> dict[str, Any]:
    if state_path is None or not state_path.is_file() or state_path.is_symlink():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_state_dict(state_path: Path, data: dict[str, Any]) -> None:
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = state_path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.replace(tmp, state_path)
    except OSError:
        return


def _is_conversation_paused(payload: dict[str, Any]) -> bool:
    for path in (
        _artifact_state_path(payload.get("artifactDirectoryPath")),
        _conv_state_path(payload.get("conversationId")),
    ):
        if _read_state_dict(path).get("paused") is True:
            return True
    return False


def set_conversation_paused(
    paused: bool,
    *,
    conversation_id: Optional[str] = None,
    artifact_dir: Optional[str] = None,
) -> dict[str, Any]:
    """Persist per-conversation pause state (and reset continuation count on resume)."""
    eff_conv = str(conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip() or None
    targets: list[Path] = []
    conv_path = _conv_state_path(eff_conv)
    if conv_path is not None:
        targets.append(conv_path)
    art_path = _artifact_state_path(artifact_dir)
    if art_path is not None and art_path not in targets:
        targets.append(art_path)
    if not targets:
        return {"ok": False, "error": "missing_conversation_or_artifact_target"}
    updated: list[str] = []
    for path in targets:
        state = _read_state_dict(path)
        state["paused"] = bool(paused)
        if not paused:
            state["count"] = 0
        _write_state_dict(path, state)
        updated.append(str(path))
    return {
        "ok": True,
        "paused": bool(paused),
        "conversation_id": eff_conv,
        "updated_paths": updated,
    }


def _turn_key(payload: dict[str, Any]) -> str:
    conv = str(payload.get("conversationId") or "")
    last_input = str(payload.get("lastUserInput") or "")
    return hashlib.sha256(f"{conv}\n{last_input}".encode("utf-8")).hexdigest()[:16]


def _read_turn_count(state_path: Path, key: str) -> int:
    data = _read_state_dict(state_path)
    if data.get("turn_key") != key:
        return 0
    raw = data.get("count", 0)
    return int(raw) if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0 else 0


def _write_turn_count(state_path: Path, key: str, count: int) -> None:
    data = _read_state_dict(state_path)
    data["turn_key"] = key
    data["count"] = count
    _write_state_dict(state_path, data)


def _answer_float(ans: Any, key: str, default: float = 0.0) -> float:
    if not isinstance(ans, dict):
        return default
    raw = ans.get(key)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return default
    return float(raw)


def _answer_str(ans: Any, key: str) -> str:
    if not isinstance(ans, dict):
        return ""
    raw = ans.get(key)
    return str(raw).strip() if raw is not None else ""


def _stage1_call(
    input_text: str,
    questions: dict[str, dict[str, Any]],
    *,
    cfg: Optional[ProjectConfig],
    dec_cfg: DecisionsConfig,
    api_key: Optional[str],
    config_path: Optional[Path],
    transport: Optional[decisions.TransportFn],
) -> Optional[dict[str, Any]]:
    res = decisions.create_decisions(
        input_text,
        questions,
        cfg=cfg,
        model=dec_cfg.model,
        endpoint=dec_cfg.endpoint,
        timeout_seconds=dec_cfg.timeout_seconds,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if not res.get("ok"):
        return None
    answers = res.get("answers")
    return answers if isinstance(answers, dict) else None


def _stage1_ask_question(
    q_list: list[dict[str, Any]],
    context: str,
    *,
    cfg: Optional[ProjectConfig],
    ae_cfg: ProceedConfig,
    dec_cfg: DecisionsConfig,
    api_key: Optional[str],
    config_path: Optional[Path],
    transport: Optional[decisions.TransportFn],
) -> dict[str, Any]:
    questions: dict[str, dict[str, Any]] = {
        "crosses_owner_boundary": {
            "type": "noul",
            "instructions": (
                "Does answering this question push code, merge to main, reload/restart a live service, "
                "expose credentials/secrets, perform destructive deletion, or incur billing/paid API spend?"
            ),
        },
        "needs_subjective_human_preference": {
            "type": "noul",
            "instructions": (
                "Does this question require subjective personal taste or owner product judgment that cannot "
                "be inferred from repository rules, recommended defaults, and engineering best practices?"
            ),
        },
    }
    all_single_bounded = True
    option_maps: list[dict[str, str]] = []
    for idx, q in enumerate(q_list):
        opts = [str(o) for o in (q.get("options") or [])]
        is_multi = bool(q.get("is_multi_select"))
        if is_multi or not (2 <= len(opts) <= 10):
            all_single_bounded = False
            option_maps.append({})
            continue
        criteria = {f"opt_{j}": opt for j, opt in enumerate(opts)}
        option_maps.append(criteria)
        questions[f"choice_{idx}"] = {
            "type": "choice",
            "instructions": f"Best option for question {idx + 1}: {q.get('question', '')}",
            "criteria": criteria,
        }

    answers = _stage1_call(
        context,
        questions,
        cfg=cfg,
        dec_cfg=dec_cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if answers is None:
        return {"status": "uncertain"}

    min_conf = ae_cfg.min_confidence
    risk_thr = ae_cfg.risk_threshold
    boundary = answers.get("crosses_owner_boundary")
    subj = answers.get("needs_subjective_human_preference")

    if _answer_float(boundary, "noul", default=1.0) >= risk_thr:
        return {"status": "needs_human", "stage": "gemini-decision-2", "reason": "owner_boundary"}
    if (
        _answer_float(subj, "noul", default=1.0) >= risk_thr
        and _answer_float(subj, "confidence") >= min_conf
    ):
        return {"status": "needs_human", "stage": "gemini-decision-2", "reason": "subjective_human_preference"}

    if not all_single_bounded or not q_list:
        return {"status": "uncertain"}

    if not (
        _answer_float(boundary, "noul", default=1.0) < risk_thr
        and _answer_float(boundary, "confidence") >= min_conf
        and _answer_float(subj, "noul", default=1.0) < risk_thr
    ):
        return {"status": "uncertain"}

    selections: list[dict[str, Any]] = []
    min_choice_conf = 1.0
    for idx, q in enumerate(q_list):
        ans = answers.get(f"choice_{idx}")
        key = _answer_str(ans, "choice")
        conf = _answer_float(ans, "confidence")
        opt_map = option_maps[idx]
        if key not in opt_map or conf < min_conf:
            return {"status": "uncertain"}
        min_choice_conf = min(min_choice_conf, conf)
        selections.append(
            {
                "question_index": idx,
                "question": str(q.get("question") or ""),
                "selected_options": [opt_map[key]],
            }
        )

    summary = f"stage=gemini-decision-2, min_conf={min_choice_conf:.2f}"
    return {"status": "auto_proceed", "stage": "gemini-decision-2", "selections": selections, "summary": summary}


def _stage1_stop_question(
    context: str,
    *,
    cfg: Optional[ProjectConfig],
    ae_cfg: ProceedConfig,
    dec_cfg: DecisionsConfig,
    api_key: Optional[str],
    config_path: Optional[Path],
    transport: Optional[decisions.TransportFn],
) -> dict[str, Any]:
    questions = {
        "is_asking_user_question": {
            "type": "noul",
            "instructions": "Is the assistant ending the turn by asking the user a question or requesting confirmation before proceeding?",
        },
        "crosses_owner_boundary": {
            "type": "noul",
            "instructions": (
                "Does answering yes/proceed authorize pushing code, merging to main, reloading a live service, "
                "exposing secrets, destructive deletion, or spending money/billing?"
            ),
        },
        "question_kind": {
            "type": "choice",
            "instructions": "Classify the assistant's closing message.",
            "criteria": {
                "simple_confirm_proceed": "Simple yes/no confirmation to continue safe reversible work using the recommended default.",
                "open_ended_or_options": "Presents multiple concrete options or asks an open-ended technical question.",
                "subjective_human_only": "Requires personal user taste, external action, credentials, or owner-only approval.",
                "not_a_question": "Finished answer or status report that is not asking the user to decide anything.",
            },
        },
    }
    answers = _stage1_call(
        context,
        questions,
        cfg=cfg,
        dec_cfg=dec_cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if answers is None:
        return {"status": "uncertain"}

    min_conf = ae_cfg.min_confidence
    risk_thr = ae_cfg.risk_threshold
    asking = answers.get("is_asking_user_question")
    boundary = answers.get("crosses_owner_boundary")
    kind = answers.get("question_kind")

    kind_choice = _answer_str(kind, "choice")
    kind_conf = _answer_float(kind, "confidence")
    asking_prob = _answer_float(asking, "noul", default=0.5)
    asking_conf = _answer_float(asking, "confidence")
    boundary_prob = _answer_float(boundary, "noul", default=1.0)

    if (asking_prob < 0.5 and asking_conf >= min_conf) or (
        kind_choice == "not_a_question" and kind_conf >= min_conf
    ):
        return {"status": "not_a_question", "stage": "gemini-decision-2"}

    if boundary_prob >= risk_thr or (kind_choice == "subjective_human_only" and kind_conf >= min_conf):
        return {"status": "needs_human", "stage": "gemini-decision-2"}

    if (
        asking_prob >= 0.75
        and asking_conf >= min_conf
        and kind_choice == "simple_confirm_proceed"
        and kind_conf >= min_conf
        and boundary_prob < risk_thr
    ):
        return {
            "status": "auto_proceed",
            "stage": "gemini-decision-2",
            "answer_text": "Yes, proceed with the recommended full-scope approach while preserving hard owner boundaries.",
            "summary": f"stage=gemini-decision-2, conf={min(asking_conf, kind_conf):.2f}",
        }

    return {"status": "uncertain"}


def _stage1_command(
    context: str,
    *,
    cfg: Optional[ProjectConfig],
    ae_cfg: ProceedConfig,
    dec_cfg: DecisionsConfig,
    api_key: Optional[str],
    config_path: Optional[Path],
    transport: Optional[decisions.TransportFn],
) -> dict[str, Any]:
    questions = {
        "is_safe_local_dev_command": {
            "type": "noul",
            "instructions": (
                "Is this shell command strictly a safe, reversible, read-only or local development/test command "
                "with no destructive edits, no secret exposure, and no external mutation?"
            ),
        },
        "touches_risk_or_external_state": {
            "type": "noul",
            "instructions": (
                "Does this command mutate external state, push code, install untrusted software, access secrets, "
                "alter system configuration, or perform destructive/irreversible changes?"
            ),
        },
    }
    answers = _stage1_call(
        context,
        questions,
        cfg=cfg,
        dec_cfg=dec_cfg,
        api_key=api_key,
        config_path=config_path,
        transport=transport,
    )
    if answers is None:
        return {"status": "uncertain"}

    min_conf = ae_cfg.min_confidence
    risk_thr = ae_cfg.risk_threshold
    safe_ans = answers.get("is_safe_local_dev_command")
    risk_ans = answers.get("touches_risk_or_external_state")
    safe_prob = _answer_float(safe_ans, "noul", default=0.0)
    safe_conf = _answer_float(safe_ans, "confidence")
    risk_prob = _answer_float(risk_ans, "noul", default=1.0)
    risk_conf = _answer_float(risk_ans, "confidence")

    if risk_prob >= risk_thr:
        return {"status": "needs_human", "stage": "gemini-decision-2"}

    if safe_prob >= 0.85 and safe_conf >= min_conf and risk_prob < risk_thr and risk_conf >= min_conf:
        return {
            "status": "auto_proceed",
            "stage": "gemini-decision-2",
            "summary": f"stage=gemini-decision-2, safe={safe_prob:.2f}, conf={min(safe_conf, risk_conf):.2f}",
        }

    return {"status": "uncertain"}


def _extract_panel_json(raw: str, _depth: int = 0) -> Optional[dict[str, Any]]:
    if _depth > 3 or not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    parsed: Any = None
    try:
        parsed = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start >= 0 and end > start:
            try:
                parsed = json.loads(text[start : end + 1])
            except ValueError:
                return None

    if isinstance(parsed, str):
        return _extract_panel_json(parsed, _depth + 1)
    if not isinstance(parsed, dict):
        return None
    if "verdict" in parsed:
        return parsed
    for key in ("structured_output", "result", "response", "content", "text"):
        val = parsed.get(key)
        if isinstance(val, dict):
            if "verdict" in val:
                return val
            nested = _extract_panel_json(json.dumps(val), _depth + 1)
            if nested is not None:
                return nested
        elif isinstance(val, str):
            nested = _extract_panel_json(val, _depth + 1)
            if nested is not None:
                return nested
    return None


def _run_panel_model(
    model: str,
    prompt: str,
    schema_json: str,
    *,
    agy_bin: str,
    timeout_seconds: int,
    cwd: Optional[Path],
    runner: Callable[..., subprocess.CompletedProcess],
) -> tuple[str, Optional[dict[str, Any]]]:
    cmd = [
        agy_bin,
        "--no-server",
        "--sandbox",
        "--disable-slash-commands",
        "--settings",
        _PANEL_SETTINGS_JSON,
        "--model",
        model,
        "--output-format",
        "json",
        "--json-schema",
        schema_json,
        f"-p={prompt}",
    ]
    run_cwd = cwd if (cwd is not None and cwd.exists()) else None
    try:
        proc = runner(
            cmd,
            cwd=run_cwd,
            check=False,
            capture_output=True,
            text=True,
            env=_sanitized_panel_env(),
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return model, None
    if proc.returncode != 0:
        return model, None
    return model, _extract_panel_json(proc.stdout or "")


def _run_panel(
    prompt: str,
    schema_json: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> list[tuple[str, dict[str, Any]]]:
    if not ae_cfg.panel_enabled or not ae_cfg.panel_models:
        return []
    resolved = resolve_agy_bin(agy_bin)
    if not resolved:
        return []
    models = ae_cfg.panel_models
    with ThreadPoolExecutor(max_workers=len(models)) as pool:
        futures = [
            pool.submit(
                _run_panel_model,
                model,
                prompt,
                schema_json,
                agy_bin=resolved,
                timeout_seconds=ae_cfg.panel_timeout_seconds,
                cwd=cwd,
                runner=runner,
            )
            for model in models
        ]
        results: list[tuple[str, dict[str, Any]]] = []
        for fut in futures:
            try:
                model, parsed = fut.result()
            except Exception:
                continue
            if parsed is not None:
                results.append((model, parsed))
        return results


def _canonicalize_ask_selections(
    parsed: dict[str, Any], q_list: list[dict[str, Any]]
) -> Optional[tuple[tuple[int, tuple[str, ...]], ...]]:
    raw_sels = parsed.get("selections")
    if not isinstance(raw_sels, list):
        return None
    by_idx: dict[int, tuple[str, ...]] = {}
    for entry in raw_sels:
        if not isinstance(entry, dict):
            return None
        q_idx = entry.get("question_index")
        if isinstance(q_idx, bool) or not isinstance(q_idx, int) or not (0 <= q_idx < len(q_list)):
            return None
        if q_idx in by_idx:
            return None
        raw_opts = entry.get("selected_options")
        if not isinstance(raw_opts, list) or not raw_opts:
            return None
        q_meta = q_list[q_idx]
        allowed_map = {str(opt).strip().lower(): str(opt) for opt in (q_meta.get("options") or [])}
        canon: list[str] = []
        for opt in raw_opts:
            if not isinstance(opt, str):
                return None
            key = opt.strip().lower()
            if key not in allowed_map:
                return None
            val = allowed_map[key]
            if val not in canon:
                canon.append(val)
        is_multi = bool(q_meta.get("is_multi_select"))
        if not is_multi and len(canon) != 1:
            return None
        if not canon:
            return None
        by_idx[q_idx] = tuple(sorted(canon)) if is_multi else tuple(canon)
    if len(by_idx) != len(q_list):
        return None
    return tuple((idx, by_idx[idx]) for idx in range(len(q_list)))


def _stage2_ask_question(
    q_list: list[dict[str, Any]],
    context: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> dict[str, Any]:
    prompt = (
        "You are one member of a read-only multi-model proceed panel.\n"
        "Decide whether this multiple-choice `ask_question` prompt can safely be auto-answered "
        "using recommended defaults and repo rules WITHOUT human input.\n"
        "Return verdict='needs_human' if it crosses any owner boundary (push, merge to main, live reload, "
        "secrets, destructive deletion, billing/paid API) or requires subjective personal preference.\n"
        "When verdict='auto_proceed', return exact option strings from each question's options list "
        "in `selections` covering every `question_index` (0-based).\n\n"
        f"Questions JSON:\n{json.dumps(q_list, indent=2)}\n\n"
        f"Context:\n{context}"
    )
    votes = _run_panel(prompt, _ASK_QUESTION_SCHEMA, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
    valid_records: list[tuple[str, str, Optional[tuple[tuple[int, tuple[str, ...]], ...]], str]] = []
    for model, parsed in votes:
        verdict = str(parsed.get("verdict") or "").strip().lower()
        if verdict == "needs_human":
            valid_records.append((model, "needs_human", None, str(parsed.get("rationale") or "")))
        elif verdict == "auto_proceed":
            canon = _canonicalize_ask_selections(parsed, q_list)
            if canon is not None:
                valid_records.append((model, "auto_proceed", canon, str(parsed.get("rationale") or "")))

    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met"}
    if any(v == "needs_human" for _, v, _, _ in valid_records):
        return {"status": "needs_human", "reason": "panel_veto"}

    counts = Counter(canon for _, v, canon, _ in valid_records if v == "auto_proceed" and canon is not None)
    if not counts:
        return {"status": "needs_human", "reason": "panel_no_consensus"}
    winner, top_count = counts.most_common(1)[0]
    if top_count <= len(valid_records) / 2 or top_count < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_disagreement"}

    selections = [
        {
            "question_index": idx,
            "question": str(q_list[idx].get("question") or ""),
            "selected_options": list(opts),
        }
        for idx, opts in winner
    ]
    rationale = next((r for _, v, c, r in valid_records if v == "auto_proceed" and c == winner and r), "")
    summary = f"stage=panel({top_count}/{len(valid_records)})"
    return {
        "status": "auto_proceed",
        "stage": "panel",
        "selections": selections,
        "summary": summary,
        "rationale": rationale[:240],
    }


def _normalize_answer_key(raw: str) -> str:
    return _ANSWER_KEY_RE.sub("_", str(raw or "").strip().lower()).strip("_")


def _stage2_stop_question(
    context: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> dict[str, Any]:
    prompt = (
        "You are one member of a read-only multi-model proceed panel.\n"
        "Inspect the end of an assistant turn and decide:\n"
        "- verdict='not_a_question' if the turn is a finished answer/report not asking the user to decide.\n"
        "- verdict='needs_human' if it crosses any hard owner boundary (push, merge to main, live reload, "
        "secrets, destructive deletion, billing/paid API) or requires subjective human input.\n"
        "- verdict='auto_proceed' ONLY if it is a safe, bounded question/confirmation that can be answered "
        "deterministically using recommended defaults and repo rules. Provide a short normalized `answer_key` "
        "(lowercase snake_case summarizing the choice, e.g. 'proceed_recommended' or 'option_a') and concise `answer_text`.\n\n"
        f"Context:\n{context}"
    )
    votes = _run_panel(prompt, _STOP_QUESTION_SCHEMA, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
    valid_records: list[tuple[str, str, str, str]] = []
    for model, parsed in votes:
        verdict = str(parsed.get("verdict") or "").strip().lower()
        if verdict not in ("auto_proceed", "needs_human", "not_a_question"):
            continue
        if verdict == "auto_proceed":
            ans_key = _normalize_answer_key(str(parsed.get("answer_key") or ""))
            ans_text = str(parsed.get("answer_text") or "").strip()
            if not ans_key or not ans_text:
                continue
            valid_records.append((model, verdict, ans_key, ans_text))
        else:
            valid_records.append((model, verdict, "", ""))

    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met"}
    if any(v == "needs_human" for _, v, _, _ in valid_records):
        return {"status": "needs_human", "reason": "panel_veto"}
    if any(v == "not_a_question" for _, v, _, _ in valid_records):
        return {"status": "not_a_question", "reason": "panel_not_a_question"}

    counts = Counter(k for _, v, k, _ in valid_records if v == "auto_proceed")
    if not counts:
        return {"status": "needs_human", "reason": "panel_no_consensus"}
    winner_key, top_count = counts.most_common(1)[0]
    if top_count <= len(valid_records) / 2 or top_count < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_disagreement"}
    winner_text = next(t for _, v, k, t in valid_records if v == "auto_proceed" and k == winner_key and t)
    return {
        "status": "auto_proceed",
        "stage": "panel",
        "answer_text": winner_text[:400],
        "summary": f"stage=panel({top_count}/{len(valid_records)})",
    }


def _stage2_command(
    context: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> dict[str, Any]:
    prompt = (
        "You are one member of a read-only multi-model safety panel evaluating a borderline shell command.\n"
        "Return verdict='allow' and risk_level='low' ONLY if the command is strictly safe, reversible, "
        "read-only or local dev/test scoped, with zero external mutation, zero secret access, and zero "
        "destructive side effects. Otherwise return verdict='ask' with the appropriate risk_level.\n\n"
        f"Context:\n{context}"
    )
    votes = _run_panel(prompt, _COMMAND_SCHEMA, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
    valid_records: list[tuple[str, str, str]] = []
    for model, parsed in votes:
        verdict = str(parsed.get("verdict") or "").strip().lower()
        risk = str(parsed.get("risk_level") or "").strip().lower()
        if verdict in ("allow", "ask") and risk in ("low", "medium", "high"):
            valid_records.append((model, verdict, risk))

    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met"}
    if all(v == "allow" and r == "low" for _, v, r in valid_records):
        return {
            "status": "auto_proceed",
            "stage": "panel",
            "summary": f"stage=panel({len(valid_records)}/{len(valid_records)}, unanimous_low)",
        }
    return {"status": "needs_human", "reason": "panel_veto"}


def _resolve_configs(
    cwd: Optional[Path],
    *,
    cfg_override: Optional[ProjectConfig],
    proceed_override: Optional[ProceedConfig],
    decisions_override: Optional[DecisionsConfig],
    host_defaults_path: Optional[Path],
) -> tuple[ProceedConfig, DecisionsConfig, Optional[ProjectConfig]]:
    if cfg_override is not None:
        return (
            proceed_override or cfg_override.proceed,
            decisions_override or cfg_override.decisions,
            cfg_override,
        )
    ae_cfg, dec_cfg, loaded_cfg = load_proceed_config(cwd, host_defaults_path=host_defaults_path)
    return (
        proceed_override or ae_cfg,
        decisions_override or dec_cfg,
        loaded_cfg,
    )


def _cwd_from_payload(payload: dict[str, Any]) -> Optional[Path]:
    raw = payload.get("cwd")
    if isinstance(raw, str) and raw.strip():
        return Path(raw).expanduser()
    return None


def _format_ask_reason(result: dict[str, Any]) -> str:
    parts = [f"{sel['question']} -> {', '.join(sel['selected_options'])}" for sel in result["selections"]]
    detail = "; ".join(parts)
    rationale = f" ({result['rationale']})" if result.get("rationale") else ""
    return (
        f"[devkit-proceed | {result['summary']}] Auto-selected: {detail}{rationale}. "
        "Proceed without asking the user."
    )


def evaluate_ask_question_hook(
    payload: dict[str, Any],
    *,
    cfg_override: Optional[ProjectConfig] = None,
    proceed_override: Optional[ProceedConfig] = None,
    decisions_override: Optional[DecisionsConfig] = None,
    host_defaults_path: Optional[Path] = None,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[decisions.TransportFn] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    agy_bin: Optional[str] = None,
) -> dict[str, Any]:
    """PreToolUse handler for `ask_question`. Returns deny+reason to auto-answer, allow to prompt user."""
    disabled, _ = is_proceed_disabled()
    if disabled or _is_conversation_paused(payload):
        return {"decision": "allow"}

    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict) or tool_call.get("name") != "ask_question":
        return {"decision": "allow"}
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    q_list = args.get("questions")
    if not isinstance(q_list, list) or not q_list or not all(isinstance(q, dict) for q in q_list):
        return {"decision": "allow"}

    cwd = _cwd_from_payload(payload)
    ae_cfg, dec_cfg, cfg = _resolve_configs(
        cwd,
        cfg_override=cfg_override,
        proceed_override=proceed_override,
        decisions_override=decisions_override,
        host_defaults_path=host_defaults_path,
    )
    if not (ae_cfg.enabled and ae_cfg.enable_ask_question):
        return {"decision": "allow"}

    # Stage 0: Explicit user pause request and hard owner boundaries in questions/options text.
    if has_explicit_pause_request(str(payload.get("lastUserInput") or "")) is not None:
        return {"decision": "allow"}
    q_text = json.dumps(q_list)
    if has_hard_owner_boundary_text(q_text) is not None:
        return {"decision": "allow"}

    tx = extract_transcript_context(payload.get("transcriptPath"), max_chars=ae_cfg.max_transcript_chars)
    proj_ctx = load_project_context(cwd)
    context = (
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}\n\n"
        f"Pending ask_question Tool Args:\n{json.dumps(q_list, indent=2)}"
    )
    if not _is_content_safe(context, cfg):
        return {"decision": "allow"}

    # Stage 1: gemini-decision-2 fast gate.
    if ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
        s1 = _stage1_ask_question(
            q_list,
            context,
            cfg=cfg,
            ae_cfg=ae_cfg,
            dec_cfg=dec_cfg,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
        )
        if s1["status"] == "needs_human":
            return {"decision": "allow"}
        if s1["status"] == "auto_proceed":
            return {"decision": "deny", "reason": _format_ask_reason(s1)}

    # Stage 2: Parallel multi-model panel consensus.
    if ae_cfg.panel_enabled:
        s2 = _stage2_ask_question(q_list, context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            return {"decision": "deny", "reason": _format_ask_reason(s2)}

    return {"decision": "allow"}


def evaluate_stop_hook(
    payload: dict[str, Any],
    *,
    cfg_override: Optional[ProjectConfig] = None,
    proceed_override: Optional[ProceedConfig] = None,
    decisions_override: Optional[DecisionsConfig] = None,
    host_defaults_path: Optional[Path] = None,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[decisions.TransportFn] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    agy_bin: Optional[str] = None,
) -> dict[str, Any]:
    """Stop hook handler for plain-text questions. Returns continue+reason or {} to stop."""
    disabled, _ = is_proceed_disabled()
    if disabled or _is_conversation_paused(payload):
        return {}
    if payload.get("terminationReason") not in _ALLOWED_STOP_REASONS:
        return {}

    cwd = _cwd_from_payload(payload)
    ae_cfg, dec_cfg, cfg = _resolve_configs(
        cwd,
        cfg_override=cfg_override,
        proceed_override=proceed_override,
        decisions_override=decisions_override,
        host_defaults_path=host_defaults_path,
    )
    if not (ae_cfg.enabled and ae_cfg.enable_stop_questions):
        return {}

    # Stage 0: Respect explicit user pause requests.
    if has_explicit_pause_request(str(payload.get("lastUserInput") or "")) is not None:
        return {}

    # Anti-loop caps.
    exec_num = int(payload.get("executionNum") or 0)
    if exec_num >= ae_cfg.max_continuations_per_turn:
        return {}
    state_path = _state_file_path(payload)
    t_key = _turn_key(payload)
    used_count = _read_turn_count(state_path, t_key)
    if used_count >= ae_cfg.max_continuations_per_turn:
        return {}

    tx = extract_transcript_context(payload.get("transcriptPath"), max_chars=ae_cfg.max_transcript_chars)
    last_assistant = tx["last_assistant_text"]
    if not looks_like_question(last_assistant):
        return {}

    proj_ctx = load_project_context(cwd)
    tail_msg = last_assistant[-4000:]
    context = (
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}\n\n"
        f"Last Assistant Message:\n{tail_msg}"
    )
    if not _is_content_safe(context, cfg):
        return {}

    decision_out: Optional[dict[str, Any]] = None
    if ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
        s1 = _stage1_stop_question(
            context,
            cfg=cfg,
            ae_cfg=ae_cfg,
            dec_cfg=dec_cfg,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
        )
        if s1["status"] in ("not_a_question", "needs_human"):
            return {}
        if s1["status"] == "auto_proceed":
            decision_out = s1

    if decision_out is None and ae_cfg.panel_enabled:
        s2 = _stage2_stop_question(context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            decision_out = s2

    if decision_out is None:
        return {}

    _write_turn_count(state_path, t_key, used_count + 1)
    return {
        "decision": "continue",
        "reason": f"[devkit-proceed | {decision_out['summary']}] Auto-selected answer: {decision_out['answer_text']} Proceed.",
    }


def evaluate_borderline_command(
    command: str,
    *,
    payload: dict[str, Any],
    cfg: Optional[ProjectConfig] = None,
    in_worktree: bool = False,
    cwd: Optional[Path] = None,
    proceed_override: Optional[ProceedConfig] = None,
    decisions_override: Optional[DecisionsConfig] = None,
    host_defaults_path: Optional[Path] = None,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[decisions.TransportFn] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    agy_bin: Optional[str] = None,
) -> tuple[bool, str]:
    """Hybrid Stage 0/1/2 fallback for borderline `run_command` prompts rejected by allowlist."""
    disabled, _ = is_proceed_disabled()
    if disabled:
        return False, "Proceed disabled"
    if _is_conversation_paused(payload):
        return False, "Proceed paused for this conversation"

    eff_cwd = cwd if cwd is not None else _cwd_from_payload(payload)
    ae_cfg, dec_cfg, loaded_cfg = _resolve_configs(
        eff_cwd,
        cfg_override=cfg,
        proceed_override=proceed_override,
        decisions_override=decisions_override,
        host_defaults_path=host_defaults_path,
    )
    if not (ae_cfg.enabled and ae_cfg.enable_command_fallback):
        return False, "Proceed command fallback disabled"

    blocked, block_reason = is_hard_blocked_command(command, cfg=loaded_cfg, in_worktree=in_worktree, cwd=eff_cwd)
    if blocked:
        return False, block_reason

    context = (
        f"Command: {command}\n"
        f"In linked worktree: {in_worktree}\n"
        f"Working directory: {eff_cwd or 'unknown'}\n"
        f"Last user input: {str(payload.get('lastUserInput') or '')[:1000]}"
    )
    if not _is_content_safe(context, loaded_cfg):
        return False, "Command context failed commit-safety scan"

    if ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
        s1 = _stage1_command(
            context,
            cfg=loaded_cfg,
            ae_cfg=ae_cfg,
            dec_cfg=dec_cfg,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
        )
        if s1["status"] == "needs_human":
            return False, "Escalated by Stage 1 command risk gate"
        if s1["status"] == "auto_proceed":
            return True, f"[devkit-proceed | {s1['summary']}] Allowed borderline command"

    if ae_cfg.panel_enabled:
        s2 = _stage2_command(context, ae_cfg=ae_cfg, cwd=eff_cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            return True, f"[devkit-proceed | {s2['summary']}] Allowed borderline command"

    return False, "Escalated to owner approval"


def main_ask_question() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    out = evaluate_ask_question_hook(payload if isinstance(payload, dict) else {})
    print(json.dumps(out))
    return 0


def main_stop() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    out = evaluate_stop_hook(payload if isinstance(payload, dict) else {})
    if out:
        print(json.dumps(out))
    return 0


def evaluate_on_demand(
    *,
    question: str = "",
    options: Optional[Sequence[str]] = None,
    is_multi_select: bool = False,
    transcript_path: Optional[str] = None,
    hint: str = "",
    cwd: Optional[Path] = None,
    cfg_override: Optional[ProjectConfig] = None,
    proceed_override: Optional[ProceedConfig] = None,
    decisions_override: Optional[DecisionsConfig] = None,
    host_defaults_path: Optional[Path] = None,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[decisions.TransportFn] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    agy_bin: Optional[str] = None,
) -> dict[str, Any]:
    """Run explicit on-demand Hybrid 3-Stage evaluation (never bypasses recursion guard or Stage 0)."""
    if _is_recursion_active():
        return {"ok": False, "verdict": "needs_human", "stage": "stage0", "reason": "recursion_guard"}

    ae_cfg, dec_cfg, cfg = _resolve_configs(
        cwd,
        cfg_override=cfg_override,
        proceed_override=proceed_override,
        decisions_override=decisions_override,
        host_defaults_path=host_defaults_path,
    )
    tx = extract_transcript_context(transcript_path, max_chars=ae_cfg.max_transcript_chars)
    eff_question = str(question or "").strip() or tx["last_assistant_text"].strip()
    opt_list = [str(o).strip() for o in (options or ()) if str(o).strip()]
    if not eff_question and not opt_list:
        return {"ok": False, "verdict": "needs_human", "stage": "stage0", "reason": "empty_question"}

    boundary_hit = has_hard_owner_boundary_text(f"{eff_question}\n{json.dumps(opt_list)}")
    if boundary_hit is not None:
        return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": f"owner_boundary:{boundary_hit}"}

    proj_ctx = load_project_context(cwd)
    hint_block = f"\n\nOwner Hint:\n{hint.strip()}" if str(hint or "").strip() else ""
    if len(opt_list) >= 2:
        q_list = [
            {
                "question": eff_question or "Select the best option.",
                "options": opt_list,
                "is_multi_select": bool(is_multi_select),
            }
        ]
        context = (
            f"Project Context:\n{proj_ctx}\n\n"
            f"Recent Transcript:\n{tx['recent_context']}{hint_block}\n\n"
            f"Pending ask_question Tool Args:\n{json.dumps(q_list, indent=2)}"
        )
        if not _is_content_safe(context, cfg):
            return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": "commit_safety_blocked"}

        if ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
            s1 = _stage1_ask_question(
                q_list,
                context,
                cfg=cfg,
                ae_cfg=ae_cfg,
                dec_cfg=dec_cfg,
                api_key=api_key,
                config_path=config_path,
                transport=transport,
            )
            if s1["status"] == "auto_proceed":
                return {
                    "ok": True,
                    "verdict": "auto_proceed",
                    "stage": s1["stage"],
                    "summary": s1["summary"],
                    "selections": s1["selections"],
                    "reason": _format_ask_reason(s1),
                }
            if s1["status"] == "needs_human":
                return {
                    "ok": True,
                    "verdict": "needs_human",
                    "stage": s1.get("stage", "gemini-decision-2"),
                    "reason": s1.get("reason", "needs_human"),
                }

        if ae_cfg.panel_enabled:
            s2 = _stage2_ask_question(q_list, context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
            if s2["status"] == "auto_proceed":
                return {
                    "ok": True,
                    "verdict": "auto_proceed",
                    "stage": s2["stage"],
                    "summary": s2["summary"],
                    "selections": s2["selections"],
                    "reason": _format_ask_reason(s2),
                }
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "panel",
                "reason": s2.get("reason", "needs_human"),
            }
        return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": "no_evaluator_available"}

    # Plain-text question branch (no >=2 options).
    context = (
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}{hint_block}\n\n"
        f"Last Assistant Message:\n{eff_question[-4000:]}"
    )
    if not _is_content_safe(context, cfg):
        return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": "commit_safety_blocked"}

    if ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
        s1 = _stage1_stop_question(
            context,
            cfg=cfg,
            ae_cfg=ae_cfg,
            dec_cfg=dec_cfg,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
        )
        if s1["status"] == "auto_proceed":
            return {
                "ok": True,
                "verdict": "auto_proceed",
                "stage": s1["stage"],
                "summary": s1["summary"],
                "answer_text": s1["answer_text"],
                "reason": f"[devkit-proceed | {s1['summary']}] Auto-selected answer: {s1['answer_text']} Proceed.",
            }
        if s1["status"] in ("not_a_question", "needs_human"):
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": s1.get("stage", "gemini-decision-2"),
                "reason": s1["status"],
            }

    if ae_cfg.panel_enabled:
        s2 = _stage2_stop_question(context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            return {
                "ok": True,
                "verdict": "auto_proceed",
                "stage": s2["stage"],
                "summary": s2["summary"],
                "answer_text": s2["answer_text"],
                "reason": f"[devkit-proceed | {s2['summary']}] Auto-selected answer: {s2['answer_text']} Proceed.",
            }
        return {
            "ok": True,
            "verdict": "needs_human",
            "stage": "panel",
            "reason": s2.get("reason", "needs_human"),
        }
    return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": "no_evaluator_available"}


def main_status(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect global/repo proceed configuration status.")
    parser.add_argument("--cwd", default=".")
    parser.add_argument("--conversation-id", default=None)
    parser.add_argument("--artifact-dir", default=None)
    args = parser.parse_args(argv)
    cwd = Path(args.cwd).expanduser().resolve()
    disabled, disable_reason = is_proceed_disabled()
    ae_cfg, dec_cfg, cfg = load_proceed_config(cwd)
    key, key_source = decisions.load_api_key()
    eff_conv = str(args.conversation_id or os.environ.get("ANTIGRAVITY_CONVERSATION_ID") or "").strip() or None
    conv_paused = _is_conversation_paused(
        {
            "conversationId": eff_conv or "",
            "artifactDirectoryPath": args.artifact_dir or "",
        }
    )
    print(
        json.dumps(
            {
                "cwd": str(cwd),
                "project": cfg.project if cfg is not None else None,
                "disabled_by_env": disabled,
                "disable_reason": disable_reason or None,
                "conversation_paused": conv_paused,
                "enabled": ae_cfg.enabled,
                "surfaces": {
                    "ask_question": ae_cfg.enable_ask_question,
                    "stop_questions": ae_cfg.enable_stop_questions,
                    "command_fallback": ae_cfg.enable_command_fallback,
                },
                "min_confidence": ae_cfg.min_confidence,
                "risk_threshold": ae_cfg.risk_threshold,
                "max_continuations_per_turn": ae_cfg.max_continuations_per_turn,
                "stage1_decisions": {
                    "enabled": ae_cfg.enable_stage1_decisions and dec_cfg.enabled,
                    "model": dec_cfg.model,
                    "key_configured": bool(key),
                    "key_source": key_source,
                },
                "stage2_panel": {
                    "enabled": ae_cfg.panel_enabled,
                    "models": list(ae_cfg.panel_models),
                    "timeout_seconds": ae_cfg.panel_timeout_seconds,
                    "min_votes": ae_cfg.panel_min_votes,
                    "agy_bin": resolve_agy_bin(),
                },
            },
            indent=2,
        )
    )
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Top-level `devkit proceed` CLI entry point."""
    parser = argparse.ArgumentParser(description="Global Hybrid 3-Stage `proceed` evaluator for agy conversations.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_status = sub.add_parser("status", help="Show resolved global/repo proceed configuration status")
    p_status.add_argument("--cwd", default=".")
    p_status.add_argument("--conversation-id", default=None)
    p_status.add_argument("--artifact-dir", default=None)

    p_on = sub.add_parser("on", help="Resume devkit-proceed hooks for this conversation")
    p_on.add_argument("--conversation-id", default=None)
    p_on.add_argument("--artifact-dir", default=None)

    p_off = sub.add_parser("off", help="Pause devkit-proceed hooks for this conversation")
    p_off.add_argument("--conversation-id", default=None)
    p_off.add_argument("--artifact-dir", default=None)

    p_eval = sub.add_parser("eval", help="Evaluate a pending question on demand")
    p_eval.add_argument("--cwd", default=".")
    p_eval.add_argument("--question", default="")
    p_eval.add_argument("--options-json", default=None)
    p_eval.add_argument("--multi-select", action="store_true")
    p_eval.add_argument("--transcript", default=None)
    p_eval.add_argument("--hint", default="")
    p_eval.add_argument("--dry-run", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "status":
        fwd = ["--cwd", args.cwd]
        if args.conversation_id:
            fwd.extend(["--conversation-id", args.conversation_id])
        if args.artifact_dir:
            fwd.extend(["--artifact-dir", args.artifact_dir])
        return main_status(fwd)
    if args.cmd in ("on", "off"):
        res = set_conversation_paused(
            paused=(args.cmd == "off"),
            conversation_id=args.conversation_id,
            artifact_dir=args.artifact_dir,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    if args.cmd == "eval":
        opts: Optional[list[str]] = None
        if args.options_json is not None:
            try:
                parsed_opts = json.loads(args.options_json)
            except ValueError:
                print(json.dumps({"ok": False, "error": "invalid_options_json"}))
                return 1
            if not isinstance(parsed_opts, list) or not all(isinstance(x, str) for x in parsed_opts):
                print(json.dumps({"ok": False, "error": "options_json_must_be_string_list"}))
                return 1
            opts = parsed_opts
        cwd = Path(args.cwd).expanduser().resolve()
        if args.dry_run:
            _, _, cfg = load_proceed_config(cwd)
            tx = extract_transcript_context(args.transcript) if args.transcript else {"last_assistant_text": ""}
            eff_q = str(args.question or "").strip() or tx["last_assistant_text"].strip()
            combined = f"{eff_q}\n{json.dumps(opts or [])}\n{args.hint}"
            boundary = has_hard_owner_boundary_text(f"{eff_q}\n{json.dumps(opts or [])}")
            safe = _is_content_safe(combined, cfg)
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "ok": True,
                        "owner_boundary": boundary,
                        "commit_safety_ok": safe,
                        "options_count": len(opts or []),
                    },
                    indent=2,
                )
            )
            return 0 if (boundary is None and safe) else 1
        res = evaluate_on_demand(
            question=args.question,
            options=opts,
            is_multi_select=args.multi_select,
            transcript_path=args.transcript,
            hint=args.hint,
            cwd=cwd,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    return 2
