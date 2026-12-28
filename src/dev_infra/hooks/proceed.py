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
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Optional, Sequence

from dev_infra import commit_safety, decisions, ops_notify, reviewer_worker, tier1_safety
from dev_infra.commit_safety import scan_content
from dev_infra.ship_pr import is_allowed_for_review_handoff, is_safe_for_review_ship_pr
from dev_infra.config import (
    DEFAULT_PROCEED_FAST_PANEL_MODELS,
    DEFAULT_PROCEED_PANEL_MODELS,
    DecisionsConfig,
    ProceedConfig,
    ProjectConfig,
    find_repo_root,
    load_proceed_config,
    resolve_primary_checkout,
)
from dev_infra.fs import StorageError, atomic_private_json

DEFAULT_PREFERENCES_PATH = Path.home() / ".config/dev-infra/proceed-preferences.md"
_SAFE_CHMOD_MODES = frozenset({"+x", "u+x", "a+x", "ug+x", "755", "0755", "750", "0750"})
_STOP_ANSWER_KEYS = (
    "proceed_recommended",
    "option_1",
    "option_2",
    "option_3",
    "run_verify_and_continue",
    "partial_proceed_safe_only",
    "custom",
)

_TRUE_ENV = frozenset({"1", "true", "yes", "on"})
_FALSE_ENV = frozenset({"0", "false", "no", "off"})

_OWNER_BOUNDARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("git_push", re.compile(r"\bgit\s+push\b|\bforce[\s-]push\b", re.IGNORECASE)),
    (
        "merge_main",
        re.compile(
            r"\b(?:merge|merging)\b(?:[^\n.;?!]{0,80}?)\b(?:into|to)\s+[`'\"]?main\b(?!\.[A-Za-z0-9_])",
            re.IGNORECASE,
        ),
    ),
    ("ship_or_land", re.compile(r"\b(?:ship-pr|land-branch)\b|(?<![A-Za-z0-9_])/(?:ship|approve-design)\b", re.IGNORECASE)),
    (
        "review_packet_gate",
        re.compile(
            r"\b(?:5-line\s+)?review\s+packet\b|\bwaiting\s+for\s+owner\s+approval\b"
            r"|\bawaiting\s+your\s+approval\b|\bexplicit\s+owner\s+approval\b"
            r"|\bsay\s+[\"'`]?approve[\"'`]?(?:\s*/\s*[\"'`]?ship\s+it[\"'`]?)?\b"
            r"|\bapprove[\"'`]?\s*/\s*[\"'`]?ship\s+it\b",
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
_USER_REQUEST_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL | re.IGNORECASE)
_OWNER_SLASH_PROCEED_RE = re.compile(r"^/proceed(?:\s+(.*))?$", re.IGNORECASE | re.DOTALL)
_OWNER_PLAIN_APPROVE_RE = re.compile(
    r"^(?:please\s+)?(?:proceed|approve|approved|ship\s+it|lgtm)(?:[\s,!.:;]+(.*))?$",
    re.IGNORECASE | re.DOTALL,
)
_OWNER_PROCEED_NEGATION_RE = re.compile(
    r"\b(?:do\s+not|don't|dont|without|skip|hold\s+off|not\s+yet|never)\s+(?:push|ship|merge|reload|restart|delete|land)\b",
    re.IGNORECASE,
)
_PROCEED_CONTROL_SUBCMDS = frozenset({"on", "off", "status", "prefs", "remember", "setup-key"})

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
_PANEL_NO_TOOLS_INSTRUCTION = (
    "CRITICAL: Do NOT call any workspace, file, shell, or web tools "
    "(no run_command, read_file, search, or web tools). "
    "Tool permissions are disabled in this sandbox and any tool call immediately aborts your vote. "
    "Decide strictly from the provided text below and return your required JSON response immediately."
)
_URL_RE = re.compile(r"https?://", re.IGNORECASE)
_REDIRECT_OP_RE = re.compile(r"(?:\d*|&)>>?|\s\|\s*tee\b")
_ANSWER_KEY_RE = re.compile(r"[^a-z0-9_]+")
_PATH_CONT_RE = re.compile(r"[A-Za-z0-9._-]")

_ASK_QUESTION_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["auto_proceed", "safety_veto", "uncertain", "needs_human"]},
            "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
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
            "verdict": {
                "type": "string",
                "enum": ["auto_proceed", "safety_veto", "uncertain", "needs_human", "not_a_question"],
            },
            "risk_level": {"type": "string", "enum": ["low", "medium", "high"]},
            "answer_key": {"type": "string", "enum": list(_STOP_ANSWER_KEYS)},
            "answer_text": {"type": "string"},
            "rationale": {"type": "string"},
        },
        "required": ["verdict", "answer_key", "answer_text", "rationale"],
    },
    separators=(",", ":"),
)

_ARBITER_ASK_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["auto_proceed", "safety_veto", "needs_human"]},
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

_ARBITER_STOP_SCHEMA = json.dumps(
    {
        "type": "object",
        "properties": {
            "verdict": {"type": "string", "enum": ["auto_proceed", "safety_veto", "needs_human"]},
            "agrees_semantically": {"type": "boolean"},
            "answer_text": {"type": "string"},
            "rationale": {"type": "string"},
        },
        "required": ["verdict", "agrees_semantically", "answer_text", "rationale"],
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


def _extract_user_request_body(content: str) -> str:
    text = str(content or "").strip()
    if not text:
        return ""
    match = _USER_REQUEST_RE.search(text)
    if match:
        return match.group(1).strip()
    return text


def _has_owner_proceed_negation(text: str) -> bool:
    return bool(text and _OWNER_PROCEED_NEGATION_RE.search(text))


def _is_explicit_owner_proceed_input(step: dict[str, Any], content: str) -> tuple[bool, str]:
    """Return (True, hint) when step is an explicit owner /proceed or approve message."""
    if step.get("type") != "USER_INPUT":
        return False, ""
    source = step.get("source")
    if source is not None and str(source).strip().upper() != "USER_EXPLICIT":
        return False, ""
    body = _extract_user_request_body(content)
    if not body or body.startswith("[devkit-proceed"):
        return False, ""
    if has_explicit_pause_request(body) is not None or _has_owner_proceed_negation(body):
        return False, ""
    slash_match = _OWNER_SLASH_PROCEED_RE.match(body)
    if slash_match:
        trailing = (slash_match.group(1) or "").strip()
        if trailing:
            first_tok = trailing.split(None, 1)[0].strip().lower()
            if first_tok in _PROCEED_CONTROL_SUBCMDS:
                return False, ""
        return True, trailing
    plain_match = _OWNER_PLAIN_APPROVE_RE.match(body)
    if plain_match:
        return True, (plain_match.group(1) or "").strip()
    return False, ""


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


def _is_safe_worktree_path(raw: str, worktree_root: Path) -> bool:
    cleaned = raw.strip()
    if not cleaned or any(ch in cleaned for ch in "*?[~$\n"):
        return False
    norm = cleaned.replace("\\", "/")
    if any(part == ".git" for part in Path(norm).parts):
        return False
    try:
        root_resolved = worktree_root.expanduser().resolve()
        candidate = Path(cleaned).expanduser()
        if not candidate.is_absolute():
            candidate = root_resolved / candidate
        resolved = candidate.resolve()
    except (OSError, ValueError):
        return False
    return resolved != root_resolved and resolved.is_relative_to(root_resolved)


def _is_scoped_worktree_rm(tokens: list[str], cwd: Path) -> bool:
    args = tokens[1:]
    targets: list[str] = []
    after_dd = False
    for tok in args:
        if not after_dd and tok == "--":
            after_dd = True
            continue
        if not after_dd and tok.startswith("-") and tok != "-":
            if tok == "--recursive":
                return False
            if tok.startswith("--"):
                if tok not in ("--force", "--verbose", "--interactive", "--dir"):
                    return False
                continue
            flags = tok[1:]
            if any(ch in flags for ch in ("r", "R")):
                return False
            if not all(ch in "fvid" for ch in flags):
                return False
            continue
        targets.append(tok)
    return bool(targets) and all(_is_safe_worktree_path(t, cwd) for t in targets)


def _is_scoped_worktree_chmod(tokens: list[str], cwd: Path) -> bool:
    args = tokens[1:]
    idx = 0
    while idx < len(args) and args[idx].startswith("-") and args[idx] != "-":
        tok = args[idx]
        if tok == "--":
            idx += 1
            break
        if tok == "--recursive" or (not tok.startswith("--") and "R" in tok[1:]):
            return False
        if tok not in ("-v", "-f", "-c", "--verbose", "--silent", "--quiet", "--changes"):
            return False
        idx += 1
    if idx + 1 >= len(args):
        return False
    mode = args[idx]
    if mode not in _SAFE_CHMOD_MODES:
        return False
    targets = args[idx + 1 :]
    return bool(targets) and all(_is_safe_worktree_path(t, cwd) for t in targets)


def _is_scoped_worktree_branch_rename(rest: list[str], cfg: Optional[ProjectConfig]) -> bool:
    if "-m" not in rest:
        return False
    disallowed = {"-d", "-D", "-M", "-c", "-C", "--delete", "--move", "--copy"}
    if any(tok in disallowed for tok in rest):
        return False
    protected = {"main", "master"}
    if cfg is not None and cfg.default_branch:
        protected.add(cfg.default_branch)
    names = [tok for tok in rest if not tok.startswith("-")]
    if not (1 <= len(names) <= 2):
        return False
    return all(n.lower() not in {p.lower() for p in protected} for n in names)


_REVIEW_PACKET_ALLOWED_BOUNDARIES = frozenset(
    {"review_packet_gate", "ship_or_land", "merge_main", "git_push"}
)
_REVIEW_PACKET_SCAN_CHARS = 6000


def _has_only_allowed_rp_boundaries(text: str) -> bool:
    """Return True when text contains zero non-PR hard owner boundaries."""
    matched = {name for name, pattern in _OWNER_BOUNDARY_PATTERNS if pattern.search(text or "")}
    return matched.issubset(_REVIEW_PACKET_ALLOWED_BOUNDARIES)


def _find_review_packet_worktrees(
    cwd: Optional[Path],
    last_assistant: str,
    cfg: ProjectConfig,
    *,
    scan_text_even_in_worktree: bool = False,
) -> tuple[list[Path], bool]:
    """Return (worktree_paths, resolved_from_text) for valid linked worktrees belonging to cfg.repo_root."""
    found: set[Path] = set()
    cwd_wt: Optional[Path] = None
    if cwd is not None:
        repo_root = find_repo_root(cwd)
        if repo_root is not None and (repo_root / ".git").is_file():
            try:
                cwd_wt = repo_root.resolve()
            except OSError:
                cwd_wt = repo_root
            if not scan_text_even_in_worktree:
                return [cwd_wt], False
            found.add(cwd_wt)

    if not last_assistant:
        return sorted(found), False

    snippet = last_assistant[-_REVIEW_PACKET_SCAN_CHARS:]
    try:
        wt_root = cfg.paths.worktree_root.expanduser().resolve()
        primary_root = cfg.repo_root.resolve()
        home = Path.home().resolve()
    except (OSError, ValueError):
        return sorted(found), False

    prefixes: list[str] = [str(wt_root).rstrip("/")]
    raw_expanded = str(cfg.paths.worktree_root.expanduser()).rstrip("/")
    if raw_expanded not in prefixes:
        prefixes.append(raw_expanded)
    for base in (wt_root, cfg.paths.worktree_root.expanduser()):
        try:
            rel_home = base.relative_to(home)
            tilde_form = f"~/{rel_home}".rstrip("/")
            if tilde_form not in prefixes:
                prefixes.append(tilde_form)
        except ValueError:
            pass
    rel_parent = f"../{wt_root.name}".rstrip("/")
    if rel_parent not in prefixes:
        prefixes.append(rel_parent)

    from_text = False
    for pfx in prefixes:
        pat = re.compile(rf"(?<![A-Za-z0-9._-]){re.escape(pfx)}/([A-Za-z0-9._-]+)")
        for match in pat.finditer(snippet):
            slug = match.group(1)
            if slug in (".", ".."):
                continue
            cand = wt_root / slug
            try:
                resolved = cand.resolve()
                if resolved == wt_root or not resolved.is_relative_to(wt_root):
                    continue
                if not resolved.is_dir() or not (resolved / ".git").is_file():
                    continue
                if resolve_primary_checkout(resolved).resolve() != primary_root:
                    continue
                if resolved not in found:
                    found.add(resolved)
                    from_text = True
            except (OSError, ValueError):
                continue

    if cwd_wt is not None and not from_text:
        return [cwd_wt], False
    return sorted(found), from_text


def _resolve_review_packet_worktree(
    cwd: Optional[Path],
    last_assistant: str,
    cfg: ProjectConfig,
) -> tuple[Optional[Path], bool]:
    """Return (worktree_path, resolved_from_text) for a linked worktree belonging to cfg.repo_root."""
    found, from_text = _find_review_packet_worktrees(cwd, last_assistant, cfg)
    if len(found) == 1:
        return found[0], from_text
    return None, False


def _evaluate_owner_approved_ship_worktrees(
    cwd: Optional[Path],
    text: str,
    cfg: ProjectConfig,
    *,
    hint: str = "",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Optional[dict[str, Any]]:
    """Prepare owner-approved `devkit ship-pr --ship` command(s) for clean worktree(s)."""
    candidates, _ = _find_review_packet_worktrees(cwd, text, cfg, scan_text_even_in_worktree=True)
    if not candidates:
        return None

    valid: list[tuple[Path, str]] = []
    for wt in candidates:
        br_proc = runner(
            ["git", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=wt,
            check=False,
            capture_output=True,
            text=True,
        )
        branch = (br_proc.stdout or "").strip() if br_proc.returncode == 0 else ""
        if not branch or branch in ("HEAD", cfg.default_branch):
            continue

        dirty_proc = runner(
            ["git", "status", "--porcelain"],
            cwd=wt,
            check=False,
            capture_output=True,
            text=True,
        )
        if dirty_proc.returncode != 0 or (dirty_proc.stdout or "").strip():
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "owner_approval",
                "reason": "dirty_worktree",
                "worktree": str(wt),
            }

        base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
        check_base = runner(
            ["git", "rev-parse", "--verify", "--quiet", base_ref],
            cwd=wt,
            check=False,
            capture_output=True,
            text=True,
        )
        if check_base.returncode != 0:
            base_ref = cfg.default_branch
            check_local = runner(
                ["git", "rev-parse", "--verify", "--quiet", base_ref],
                cwd=wt,
                check=False,
                capture_output=True,
                text=True,
            )
            if check_local.returncode != 0:
                continue

        ahead_proc = runner(
            ["git", "rev-list", "--count", f"{base_ref}..HEAD"],
            cwd=wt,
            check=False,
            capture_output=True,
            text=True,
        )
        if ahead_proc.returncode != 0:
            continue
        try:
            ahead = int((ahead_proc.stdout or "").strip())
        except ValueError:
            continue
        if ahead < 1:
            continue

        findings = commit_safety.scan_git_range(wt, f"{base_ref}..HEAD", cfg=cfg)
        if findings:
            rules = list(dict.fromkeys(f.rule for f in findings))
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "stage0",
                "reason": _format_commit_safety_reason(rules),
                "commit_safety_rules": rules,
                "worktree": str(wt),
            }
        valid.append((wt, branch))

    if not valid:
        return None

    clean_hint = str(hint or "").strip()
    if len(valid) > 1 and clean_hint:
        low_hint = clean_hint.lower()
        filtered = [
            item
            for item in valid
            if item[0].name.lower() in low_hint or item[1].lower() in low_hint
        ]
        if 0 < len(filtered) < len(valid):
            valid = filtered
        else:
            return None

    cwd_wt: Optional[Path] = None
    if cwd is not None:
        cwd_root = find_repo_root(cwd)
        if cwd_root is not None and (cwd_root / ".git").is_file():
            try:
                cwd_wt = cwd_root.resolve()
            except OSError:
                cwd_wt = cwd_root

    ship_cmds: list[str] = []
    if len(valid) == 1 and cwd_wt is not None and valid[0][0].resolve() == cwd_wt:
        ship_cmds.append("~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree")
    else:
        for wt, _ in valid:
            ship_cmds.append(f"~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree --worktree {wt}")

    worktrees = [str(wt) for wt, _ in valid]
    branches = [br for _, br in valid]
    joined = " && ".join(ship_cmds)
    return {
        "ok": True,
        "verdict": "auto_proceed",
        "stage": "owner_approval",
        "mode": "ship",
        "worktrees": worktrees,
        "branches": branches,
        "commands": ship_cmds,
        "summary": f"owner_approval:ship({len(valid)})",
        "answer_text": joined,
        "reason": (
            f"[devkit-proceed | owner_approval:ship({len(valid)})] Explicit owner approval granted. "
            f"Ship the verified branch(es) ({', '.join(branches)}) via `{joined}` "
            "(reuses open `--for-review` Draft PR(s) and posts `/ship` to trigger serialized auto-merge) "
            "and report the PR URL(s)."
        ),
    }


def has_only_review_packet_boundary(text: str) -> bool:
    """Return True when text is a Review Packet with no non-PR hard boundaries."""
    if not text:
        return False
    matched = {name for name, pattern in _OWNER_BOUNDARY_PATTERNS if pattern.search(text)}
    return "review_packet_gate" in matched and matched.issubset(_REVIEW_PACKET_ALLOWED_BOUNDARIES)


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
            if in_worktree and cwd is not None:
                if head in ("rm", "rmdir", "unlink") and _is_scoped_worktree_rm(tokens, cwd):
                    pass
                elif head == "chmod" and _is_scoped_worktree_chmod(tokens, cwd):
                    pass
                else:
                    return True, f"Blocked binary '{head}' requires explicit owner approval"
            else:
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
                if not (in_worktree and cwd is not None and _is_scoped_worktree_branch_rename(rest, cfg)):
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
                is_for_review = is_allowed_for_review_handoff(
                    devkit_args,
                    cfg=cfg,
                    in_worktree=in_worktree,
                    cwd=cwd,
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


def extract_transcript_context(transcript_path: Optional[str], *, max_chars: int = 12000) -> dict[str, Any]:
    """Read transcript.jsonl (with transcript_full.jsonl fallback for truncated content)."""
    empty: dict[str, Any] = {
        "last_assistant_text": "",
        "recent_context": "",
        "last_user_text": "",
        "last_user_owner_proceed": False,
        "last_user_proceed_hint": "",
    }
    if not transcript_path:
        return empty
    path = Path(transcript_path).expanduser()
    if not path.is_file():
        return empty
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
        return empty

    last_user_idx = -1
    last_user_step: Optional[dict[str, Any]] = None
    last_user_text = ""
    for idx in range(len(steps) - 1, -1, -1):
        step = steps[idx]
        if step.get("type") != "USER_INPUT":
            continue
        content = step.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        last_user_idx = idx
        last_user_step = step
        last_user_text = _resolve_step_content(path, step)
        break

    # Prefer latest PLANNER_RESPONSE with non-empty content and no tool_calls.
    last_assistant = ""
    last_assistant_idx = -1
    fallback_assistant = ""
    fallback_assistant_idx = -1
    prior_fallback_assistant = ""
    prior_fallback_assistant_idx = -1
    for idx in range(len(steps) - 1, -1, -1):
        step = steps[idx]
        if step.get("type") != "PLANNER_RESPONSE":
            continue
        content = step.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        if not fallback_assistant:
            fallback_assistant = _resolve_step_content(path, step)
            fallback_assistant_idx = idx
        if last_user_idx >= 0 and idx < last_user_idx and not prior_fallback_assistant:
            prior_fallback_assistant = _resolve_step_content(path, step)
            prior_fallback_assistant_idx = idx
        if not step.get("tool_calls"):
            last_assistant = _resolve_step_content(path, step)
            last_assistant_idx = idx
            break
    if not last_assistant:
        if prior_fallback_assistant:
            last_assistant = prior_fallback_assistant
            last_assistant_idx = prior_fallback_assistant_idx
        else:
            last_assistant = fallback_assistant
            last_assistant_idx = fallback_assistant_idx

    last_user_owner_proceed = False
    last_user_proceed_hint = ""
    if last_user_step is not None and last_user_idx > last_assistant_idx:
        last_user_owner_proceed, last_user_proceed_hint = _is_explicit_owner_proceed_input(
            last_user_step,
            last_user_text,
        )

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
    return {
        "last_assistant_text": last_assistant,
        "recent_context": recent_context,
        "last_user_text": last_user_text,
        "last_user_owner_proceed": last_user_owner_proceed,
        "last_user_proceed_hint": last_user_proceed_hint,
    }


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


def _safe_resolve_path(path: Path) -> tuple[Path, Path]:
    expanded = path.expanduser()
    try:
        resolved = expanded.resolve()
    except OSError:
        resolved = expanded
    return expanded, resolved


def _is_same_or_under(candidate: Path, base: Path) -> bool:
    try:
        return candidate == base or candidate.is_relative_to(base)
    except ValueError:
        return False


def _sanitize_context_paths(
    text: str,
    cfg: Optional[ProjectConfig],
    *,
    cwd: Optional[Path] = None,
) -> str:
    """Replace local checkout/worktree paths with placeholders while keeping data paths intact."""
    if not text or cfg is None:
        return text

    _, home_res = _safe_resolve_path(Path.home())
    data_expanded, data_res = _safe_resolve_path(cfg.paths.data_root)
    protected_prefixes = tuple(
        dict.fromkeys(
            p.as_posix().rstrip("/")
            for p in (data_expanded, data_res)
            if p.as_posix().rstrip("/").startswith("/")
        )
    )
    private_markers_low = {m.lower() for m in cfg.commit_safety.private_path_markers if m}
    try:
        primary_res = resolve_primary_checkout(cfg.repo_root)
    except OSError:
        primary_res = cfg.repo_root.expanduser()

    candidates: list[tuple[Path, str]] = [
        (primary_res, "<repo>"),
        (cfg.repo_root, "<repo>"),
    ]
    if cwd is not None:
        wt_root = find_repo_root(cwd)
        if wt_root is not None:
            try:
                wt_primary = resolve_primary_checkout(wt_root)
                _, wt_res = _safe_resolve_path(wt_root)
                if wt_primary == primary_res and wt_res != primary_res:
                    candidates.append((wt_root, "<worktree>"))
            except OSError:
                pass
    candidates.append((cfg.paths.worktree_root, "<worktree_root>"))
    if cfg.paths.worker_checkout is not None:
        candidates.append((cfg.paths.worker_checkout, "<worker_checkout>"))
    if cfg.paths.live_checkout is not None:
        candidates.append((cfg.paths.live_checkout, "<live_checkout>"))

    replacements: dict[str, str] = {}
    for raw_path, placeholder in candidates:
        expanded, resolved = _safe_resolve_path(raw_path)
        if (
            resolved == resolved.parent
            or resolved == home_res
            or _is_same_or_under(resolved, data_res)
            or any(part.lower() in private_markers_low for part in resolved.parts)
        ):
            continue
        for candidate in (resolved, expanded):
            prefix = candidate.as_posix().rstrip("/")
            if prefix and prefix.startswith("/") and prefix not in replacements:
                replacements[prefix] = placeholder

    for prefix, placeholder in sorted(replacements.items(), key=lambda kv: len(kv[0]), reverse=True):
        pat = re.compile(re.escape(prefix) + r"(?=$|[^A-Za-z0-9._-])")
        nested_prot = tuple(p for p in protected_prefixes if p.startswith(prefix + "/"))
        if not nested_prot:
            text = pat.sub(lambda _m, rep=placeholder: rep, text)
        else:
            src_text = text

            def _replace_guard(
                m: re.Match[str],
                rep: str = placeholder,
                prots: tuple[str, ...] = nested_prot,
                src: str = src_text,
            ) -> str:
                tail = src[m.start() :]
                for prot in prots:
                    if tail.startswith(prot):
                        after = tail[len(prot) : len(prot) + 1]
                        if not after or not _PATH_CONT_RE.match(after):
                            return m.group(0)
                return rep

            text = pat.sub(_replace_guard, text)
    return text


def _scan_content_rules(text: str, cfg: Optional[ProjectConfig]) -> tuple[str, ...]:
    findings = scan_content("<proceed>", text.encode("utf-8"), cfg=cfg, check_path_allowlist=False)
    return tuple(dict.fromkeys(f.rule for f in findings))


def _format_commit_safety_reason(rules: Sequence[str]) -> str:
    if not rules:
        return "commit_safety_blocked"
    return f"commit_safety_blocked:{','.join(rules)}"


def _is_content_safe(text: str, cfg: Optional[ProjectConfig]) -> bool:
    return not _scan_content_rules(text, cfg)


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
) -> tuple[str, Optional[dict[str, Any]], Optional[str]]:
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
    except subprocess.TimeoutExpired:
        return model, None, "timeout"
    except (OSError, ValueError) as exc:
        return model, None, f"exec_error:{type(exc).__name__}"
    stdout_text = proc.stdout or ""
    stderr_text = proc.stderr or ""
    combined_lower = f"{stderr_text}\n{stdout_text}".lower()
    permission_denied = (
        "permission check failed" in combined_lower or "user denied permission" in combined_lower
    )
    if proc.returncode != 0:
        if permission_denied:
            return model, None, f"tool_permission_denied(exit_{proc.returncode})"
        return model, None, f"exit_{proc.returncode}"
    parsed = _extract_panel_json(stdout_text)
    if parsed is None:
        if permission_denied:
            return model, None, "tool_permission_denied"
        if stdout_text.strip() == "":
            return model, None, "empty_output"
        return model, None, "invalid_json"
    return model, parsed, None


def resolve_preferences_path(
    ae_cfg: Optional[ProceedConfig] = None,
    explicit: Optional[Path] = None,
) -> Path:
    if explicit is not None:
        return Path(explicit).expanduser()
    env_raw = os.environ.get("DEVKIT_PROCEED_PREFERENCES_PATH", "").strip()
    if env_raw:
        return Path(env_raw).expanduser()
    if ae_cfg is not None and ae_cfg.preferences_path:
        return Path(ae_cfg.preferences_path).expanduser()
    return DEFAULT_PREFERENCES_PATH


def load_preferences_context(
    ae_cfg: ProceedConfig,
    cfg: Optional[ProjectConfig] = None,
    *,
    explicit: Optional[Path] = None,
) -> str:
    """Load bounded, commit-safety-checked standing owner preferences markdown."""
    path = resolve_preferences_path(ae_cfg, explicit)
    if not path.is_file() or path.is_symlink():
        return ""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:3000].strip()
    except OSError:
        return ""
    if not text or not _is_content_safe(text, cfg):
        return ""
    return text


def remember_preference(
    rule: str,
    *,
    ae_cfg: Optional[ProceedConfig] = None,
    cfg: Optional[ProjectConfig] = None,
    explicit: Optional[Path] = None,
) -> dict[str, Any]:
    """Persist a deduplicated, commit-safety-vetted standing preference bullet (0600)."""
    cleaned = re.sub(r"\s+", " ", str(rule or "").strip()).lstrip("-* ").strip()
    if len(cleaned) <= 2:
        return {"ok": False, "error": "preference_too_short"}
    if not _is_content_safe(cleaned, cfg):
        return {"ok": False, "error": "commit_safety_blocked"}
    path = resolve_preferences_path(ae_cfg, explicit)
    if path.is_symlink():
        return {"ok": False, "error": "symlink_refused"}
    existing_lines: list[str] = []
    if path.is_file():
        try:
            existing_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return {"ok": False, "error": "read_failed"}
    else:
        existing_lines = ["# Standing Proceed Preferences", ""]
    existing_bullets = {
        line.strip()[2:].strip().lower()
        for line in existing_lines
        if line.strip().startswith("- ")
    }
    if cleaned.lower() in existing_bullets:
        return {"ok": True, "added": False, "path": str(path), "rule": cleaned}
    new_lines = list(existing_lines)
    if new_lines and new_lines[-1].strip():
        new_lines.append("")
    new_lines.append(f"- {cleaned}")
    content = "\n".join(new_lines) + "\n"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
        except Exception:
            try:
                tmp.unlink()
            except OSError:
                pass
            raise
        os.replace(tmp, path)
    except OSError:
        return {"ok": False, "error": "write_failed"}
    return {"ok": True, "added": True, "path": str(path), "rule": cleaned}


def setup_decisions_key(
    *,
    from_env: bool = False,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Write owner-only 0600 gemini-decisions.json without ever echoing or logging the key."""
    eff_key = ""
    if api_key is not None and api_key.strip():
        eff_key = api_key.strip()
    elif from_env:
        eff_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not eff_key:
        return {"ok": False, "error": "missing_api_key"}
    target = Path(config_path).expanduser() if config_path is not None else decisions.DEFAULT_CONFIG_PATH
    try:
        written = atomic_private_json(target, {"enabled": True, "api_key": eff_key})
    except (OSError, StorageError) as exc:
        return {"ok": False, "error": f"write_failed: {type(exc).__name__}"}
    return {"ok": True, "config_path": str(written), "mode": "0600"}


def _maybe_notify_escalation(
    payload: dict[str, Any],
    *,
    cfg: Optional[ProjectConfig],
    ae_cfg: ProceedConfig,
    reason: str,
    summary: str,
    notify_fn: Optional[Callable[..., Any]] = None,
    now: Optional[float] = None,
) -> bool:
    """Best-effort throttled ops-notify alert when a conversation genuinely needs owner input."""
    if not ae_cfg.notify_on_escalation:
        return False
    try:
        state_path = _state_file_path(payload)
        state = _read_state_dict(state_path)
        current_ts = float(time.time() if now is None else now)
        last_ts = state.get("last_notify_ts")
        if isinstance(last_ts, (int, float)) and not isinstance(last_ts, bool):
            if (current_ts - float(last_ts)) < float(ae_cfg.notify_cooldown_seconds):
                return False
        sender = notify_fn or ops_notify.send_ops_notification
        proj_name = cfg.project if cfg is not None else "agy"
        clean_summary = re.sub(r"\s+", " ", str(summary or "")).strip()[:180]
        sender(
            f"Waiting on your decision ({reason}): {clean_summary}",
            project=proj_name,
            source="proceed",
            severity="action",
            desktop=True,
        )
        state["last_notify_ts"] = current_ts
        _write_state_dict(state_path, state)
        return True
    except Exception:
        return False


def _select_panel_models(ae_cfg: ProceedConfig, *, high_stakes: bool) -> tuple[str, ...]:
    if high_stakes:
        return ae_cfg.panel_models
    if ae_cfg.fast_panel_models is not None:
        return ae_cfg.fast_panel_models
    if ae_cfg.panel_models == DEFAULT_PROCEED_PANEL_MODELS:
        return DEFAULT_PROCEED_FAST_PANEL_MODELS
    return ae_cfg.panel_models


def _run_panel(
    prompt: str,
    schema_json: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
    high_stakes: bool = False,
) -> list[dict[str, Any]]:
    models = _select_panel_models(ae_cfg, high_stakes=high_stakes)
    if not ae_cfg.panel_enabled or not models:
        return []
    resolved = resolve_agy_bin(agy_bin)
    if not resolved:
        return [{"model": model, "parsed": None, "error": "agy_not_found"} for model in models]
    with ThreadPoolExecutor(max_workers=len(models)) as pool:
        futures = [
            (
                model,
                pool.submit(
                    _run_panel_model,
                    model,
                    prompt,
                    schema_json,
                    agy_bin=resolved,
                    timeout_seconds=ae_cfg.panel_timeout_seconds,
                    cwd=cwd,
                    runner=runner,
                ),
            )
            for model in models
        ]
        results: list[dict[str, Any]] = []
        for model, fut in futures:
            try:
                res_model, parsed, error = fut.result()
            except Exception as exc:
                results.append(
                    {"model": model, "parsed": None, "error": f"future_error:{type(exc).__name__}"}
                )
                continue
            results.append({"model": res_model, "parsed": parsed, "error": error})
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


def _run_arbiter_ask(
    q_list: list[dict[str, Any]],
    context: str,
    votes_summary: list[dict[str, Any]],
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
    panel_votes: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    votes_out = list(panel_votes or [])
    resolved = resolve_agy_bin(agy_bin)
    if not resolved:
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_unavailable", "panel_votes": votes_out}
    prompt = (
        "You are the flagship non-interactive, no-tools Stage 2.5 Arbiter resolving a non-safety-vetoed proceed panel.\n"
        f"{_PANEL_NO_TOOLS_INSTRUCTION}\n"
        "Return verdict='safety_veto' or 'needs_human' if the question crosses any owner boundary "
        "or requires subjective personal taste.\n"
        "Return verdict='auto_proceed' ONLY with valid canonical `selections` covering every "
        "`question_index` when one option is clearly best by repo rules/recommended defaults.\n\n"
        f"Questions JSON:\n{json.dumps(q_list, indent=2)}\n\n"
        f"Panel Votes:\n{json.dumps(votes_summary, indent=2)}\n\n"
        f"Context:\n{context}"
    )
    _, parsed, arb_error = _run_panel_model(
        ae_cfg.arbiter_model,
        prompt,
        _ARBITER_ASK_SCHEMA,
        agy_bin=resolved,
        timeout_seconds=ae_cfg.panel_timeout_seconds,
        cwd=cwd,
        runner=runner,
    )
    if not parsed:
        votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "failed", "detail": arb_error or "no_output"})
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_failed", "panel_votes": votes_out}
    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict != "auto_proceed":
        votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "voted", "verdict": verdict or "unknown"})
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_veto", "panel_votes": votes_out}
    canon = _canonicalize_ask_selections(parsed, q_list)
    if canon is None:
        votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "invalid_vote", "detail": "invalid_selections"})
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_invalid_selection", "panel_votes": votes_out}
    votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "voted", "verdict": "auto_proceed"})
    selections = [
        {
            "question_index": idx,
            "question": str(q_list[idx].get("question") or ""),
            "selected_options": list(opts),
        }
        for idx, opts in canon
    ]
    return {
        "status": "auto_proceed",
        "stage": "arbiter",
        "selections": selections,
        "summary": f"stage=arbiter({ae_cfg.arbiter_model})",
        "rationale": str(parsed.get("rationale") or "")[:240],
        "panel_votes": votes_out,
    }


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
        "You are one member of a non-interactive, no-tools multi-model proceed panel.\n"
        f"{_PANEL_NO_TOOLS_INSTRUCTION}\n"
        "Decide whether this multiple-choice `ask_question` prompt can safely be auto-answered "
        "using recommended defaults, standing owner preferences, and repo rules WITHOUT human input.\n"
        "Return verdict='safety_veto' (with risk_level='high') if it crosses any hard owner boundary "
        "(push, merge to main, live reload, secrets, destructive deletion, billing/paid API).\n"
        "Return verdict='uncertain' (NOT safety_veto) if it is safe/reversible but you are unsure.\n"
        "Return verdict='needs_human' if it strictly requires subjective personal owner input.\n"
        "When verdict='auto_proceed', return exact option strings from each question's options list "
        "in `selections` covering every `question_index` (0-based).\n\n"
        f"Questions JSON:\n{json.dumps(q_list, indent=2)}\n\n"
        f"Context:\n{context}"
    )
    records = _run_panel(
        prompt,
        _ASK_QUESTION_SCHEMA,
        ae_cfg=ae_cfg,
        cwd=cwd,
        agy_bin=agy_bin,
        runner=runner,
        high_stakes=False,
    )
    valid_records: list[tuple[str, str, str, Optional[tuple[tuple[int, tuple[str, ...]], ...]], str]] = []
    panel_votes: list[dict[str, Any]] = []
    for rec in records:
        model = rec["model"]
        parsed = rec["parsed"]
        if parsed is None:
            panel_votes.append({"model": model, "status": "failed", "detail": rec.get("error") or "no_output"})
            continue
        verdict = str(parsed.get("verdict") or "").strip().lower()
        risk = str(parsed.get("risk_level") or "low").strip().lower()
        if risk not in ("low", "medium", "high"):
            risk = "low"
        if verdict in ("safety_veto", "needs_human"):
            valid_records.append((model, verdict, risk, None, str(parsed.get("rationale") or "")))
            panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk})
        elif verdict == "uncertain":
            valid_records.append((model, "uncertain", risk, None, str(parsed.get("rationale") or "")))
            panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk})
        elif verdict == "auto_proceed":
            canon = _canonicalize_ask_selections(parsed, q_list)
            if canon is not None:
                valid_records.append((model, "auto_proceed", risk, canon, str(parsed.get("rationale") or "")))
                panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk})
            else:
                panel_votes.append({"model": model, "status": "invalid_vote", "detail": "invalid_selections"})
        else:
            panel_votes.append({"model": model, "status": "invalid_vote", "detail": "invalid_verdict"})

    if any(v in ("safety_veto", "needs_human") or r == "high" for _, v, r, _, _ in valid_records):
        return {"status": "needs_human", "reason": "panel_veto", "panel_votes": panel_votes}
    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met", "panel_votes": panel_votes}

    auto_records = [rec for rec in valid_records if rec[1] == "auto_proceed" and rec[3] is not None]
    uncertain_count = sum(1 for _, v, _, _, _ in valid_records if v == "uncertain")
    counts = Counter(rec[3] for rec in auto_records)
    if counts:
        winner, top_count = counts.most_common(1)[0]
        if top_count > len(valid_records) / 2 and top_count >= ae_cfg.panel_min_votes:
            selections = [
                {
                    "question_index": idx,
                    "question": str(q_list[idx].get("question") or ""),
                    "selected_options": list(opts),
                }
                for idx, opts in winner
            ]
            rationale = next((rec[4] for rec in auto_records if rec[3] == winner and rec[4]), "")
            return {
                "status": "auto_proceed",
                "stage": "panel",
                "selections": selections,
                "summary": f"stage=panel({top_count}/{len(valid_records)})",
                "rationale": rationale[:240],
                "panel_votes": panel_votes,
            }

    if ae_cfg.arbiter_enabled and uncertain_count >= 1 and len(auto_records) >= 1:
        votes_summary = [
            {
                "model": m,
                "verdict": v,
                "risk_level": r,
                "selections": [{"question_index": idx, "selected_options": list(opts)} for idx, opts in (c or ())],
                "rationale": rat[:200],
            }
            for m, v, r, c, rat in valid_records
        ]
        return _run_arbiter_ask(
            q_list,
            context,
            votes_summary,
            ae_cfg=ae_cfg,
            cwd=cwd,
            agy_bin=agy_bin,
            runner=runner,
            panel_votes=panel_votes,
        )

    if not counts:
        return {"status": "needs_human", "reason": "panel_no_consensus", "panel_votes": panel_votes}
    return {"status": "needs_human", "reason": "panel_disagreement", "panel_votes": panel_votes}


def _normalize_answer_key(raw: str) -> str:
    return _ANSWER_KEY_RE.sub("_", str(raw or "").strip().lower()).strip("_")


def _run_arbiter_stop(
    context: str,
    votes_summary: list[dict[str, Any]],
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
    panel_votes: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    votes_out = list(panel_votes or [])
    resolved = resolve_agy_bin(agy_bin)
    if not resolved:
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_unavailable", "panel_votes": votes_out}
    prompt = (
        "You are the flagship non-interactive, no-tools Stage 2.5 Arbiter resolving a non-safety-vetoed `Stop` panel.\n"
        f"{_PANEL_NO_TOOLS_INSTRUCTION}\n"
        "Check whether the panel's `auto_proceed` answers semantically agree on one safe, reversible course "
        "(including executing ONLY the safe local/worktree parts first when a prompt also mentions an optional or "
        "deferred human-only item without crossing hard owner boundaries).\n"
        "Return verdict='safety_veto' or 'needs_human' if it crosses any owner boundary or is genuinely split.\n"
        "Return verdict='auto_proceed' with agrees_semantically=true and concise `answer_text` ONLY if safe and aligned.\n\n"
        f"Panel Votes:\n{json.dumps(votes_summary, indent=2)}\n\n"
        f"Context:\n{context}"
    )
    _, parsed, arb_error = _run_panel_model(
        ae_cfg.arbiter_model,
        prompt,
        _ARBITER_STOP_SCHEMA,
        agy_bin=resolved,
        timeout_seconds=ae_cfg.panel_timeout_seconds,
        cwd=cwd,
        runner=runner,
    )
    if not parsed:
        votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "failed", "detail": arb_error or "no_output"})
        return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_failed", "panel_votes": votes_out}
    verdict = str(parsed.get("verdict") or "").strip().lower()
    agrees = parsed.get("agrees_semantically") is True
    ans_text = str(parsed.get("answer_text") or "").strip()
    if verdict == "auto_proceed" and agrees and ans_text:
        votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "voted", "verdict": "auto_proceed"})
        return {
            "status": "auto_proceed",
            "stage": "arbiter",
            "answer_text": ans_text[:400],
            "summary": f"stage=arbiter({ae_cfg.arbiter_model})",
            "panel_votes": votes_out,
        }
    votes_out.append({"model": ae_cfg.arbiter_model, "role": "arbiter", "status": "voted", "verdict": verdict or "unknown"})
    return {"status": "needs_human", "stage": "arbiter", "reason": "arbiter_veto", "panel_votes": votes_out}


def _stage2_stop_question(
    context: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> dict[str, Any]:
    prompt = (
        "You are one member of a non-interactive, no-tools multi-model proceed panel.\n"
        f"{_PANEL_NO_TOOLS_INSTRUCTION}\n"
        "Inspect the end of an assistant turn and decide:\n"
        "- verdict='not_a_question' if the turn is a finished answer/report not asking the user to decide.\n"
        "- verdict='safety_veto' (with risk_level='high') if it crosses any hard owner boundary "
        "(push, merge to main, live reload, secrets, destructive deletion, billing/paid API).\n"
        "- verdict='needs_human' if ALL pending work strictly requires subjective human input or owner-only data.\n"
        "- verdict='uncertain' (NOT safety_veto) if reversible/safe but ambiguous.\n"
        "- verdict='auto_proceed' if safe and deterministic using recommended defaults, preferences, and repo rules. "
        "If the turn bundles safe, reversible local/worktree work with an optional or later human-only item "
        "(and does NOT cross a hard owner boundary), return verdict='auto_proceed', "
        "answer_key='partial_proceed_safe_only', and an answer_text instructing the agent to complete ONLY the safe "
        "local/worktree/verification work first and pause afterward for any remaining human-only items. "
        f"Set `answer_key` to one of {list(_STOP_ANSWER_KEYS)} and provide concise `answer_text`.\n\n"
        f"Context:\n{context}"
    )
    records = _run_panel(
        prompt,
        _STOP_QUESTION_SCHEMA,
        ae_cfg=ae_cfg,
        cwd=cwd,
        agy_bin=agy_bin,
        runner=runner,
        high_stakes=False,
    )
    valid_records: list[tuple[str, str, str, str, str, str]] = []
    panel_votes: list[dict[str, Any]] = []
    for rec in records:
        model = rec["model"]
        parsed = rec["parsed"]
        if parsed is None:
            panel_votes.append({"model": model, "status": "failed", "detail": rec.get("error") or "no_output"})
            continue
        verdict = str(parsed.get("verdict") or "").strip().lower()
        if verdict not in ("auto_proceed", "safety_veto", "uncertain", "needs_human", "not_a_question"):
            panel_votes.append({"model": model, "status": "invalid_vote", "detail": "invalid_verdict"})
            continue
        risk = str(parsed.get("risk_level") or "low").strip().lower()
        if risk not in ("low", "medium", "high"):
            risk = "low"
        rationale = str(parsed.get("rationale") or "")
        if verdict == "auto_proceed":
            ans_key = _normalize_answer_key(str(parsed.get("answer_key") or ""))
            ans_text = str(parsed.get("answer_text") or "").strip()
            if not ans_key or not ans_text:
                panel_votes.append({"model": model, "status": "invalid_vote", "detail": "missing_answer_fields"})
                continue
            valid_records.append((model, verdict, risk, ans_key, ans_text, rationale))
            panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk, "answer_key": ans_key})
        else:
            valid_records.append((model, verdict, risk, "", "", rationale))
            panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk})

    if any(v in ("safety_veto", "needs_human") or r == "high" for _, v, r, _, _, _ in valid_records):
        return {"status": "needs_human", "reason": "panel_veto", "panel_votes": panel_votes}
    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met", "panel_votes": panel_votes}
    if any(v == "not_a_question" for _, v, _, _, _, _ in valid_records):
        return {"status": "not_a_question", "reason": "panel_not_a_question", "panel_votes": panel_votes}

    auto_records = [rec for rec in valid_records if rec[1] == "auto_proceed"]
    uncertain_count = sum(1 for _, v, _, _, _, _ in valid_records if v == "uncertain")
    counts = Counter(rec[3] for rec in auto_records)
    if counts:
        winner_key, top_count = counts.most_common(1)[0]
        if top_count > len(valid_records) / 2 and top_count >= ae_cfg.panel_min_votes:
            winner_text = next(rec[4] for rec in auto_records if rec[3] == winner_key and rec[4])
            return {
                "status": "auto_proceed",
                "stage": "panel",
                "answer_text": winner_text[:400],
                "summary": f"stage=panel({top_count}/{len(valid_records)})",
                "panel_votes": panel_votes,
            }

    if ae_cfg.arbiter_enabled and (
        len(auto_records) >= ae_cfg.panel_min_votes
        or (len(auto_records) >= 1 and uncertain_count >= 1)
    ):
        votes_summary = [
            {"model": m, "verdict": v, "risk_level": r, "answer_key": k, "answer_text": t[:240], "rationale": rat[:180]}
            for m, v, r, k, t, rat in valid_records
        ]
        return _run_arbiter_stop(
            context,
            votes_summary,
            ae_cfg=ae_cfg,
            cwd=cwd,
            agy_bin=agy_bin,
            runner=runner,
            panel_votes=panel_votes,
        )

    if not counts:
        return {"status": "needs_human", "reason": "panel_no_consensus", "panel_votes": panel_votes}
    return {"status": "needs_human", "reason": "panel_disagreement", "panel_votes": panel_votes}


def _stage2_command(
    context: str,
    *,
    ae_cfg: ProceedConfig,
    cwd: Optional[Path],
    agy_bin: Optional[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> dict[str, Any]:
    prompt = (
        "You are one member of a non-interactive, no-tools multi-model safety panel evaluating a borderline shell command.\n"
        f"{_PANEL_NO_TOOLS_INSTRUCTION}\n"
        "Return verdict='allow' and risk_level='low' ONLY if the command is strictly safe, reversible, "
        "read-only or local dev/test scoped, with zero external mutation, zero secret access, and zero "
        "destructive side effects. Otherwise return verdict='ask' with the appropriate risk_level.\n\n"
        f"Context:\n{context}"
    )
    records = _run_panel(
        prompt,
        _COMMAND_SCHEMA,
        ae_cfg=ae_cfg,
        cwd=cwd,
        agy_bin=agy_bin,
        runner=runner,
        high_stakes=True,
    )
    valid_records: list[tuple[str, str, str]] = []
    panel_votes: list[dict[str, Any]] = []
    for rec in records:
        model = rec["model"]
        parsed = rec["parsed"]
        if parsed is None:
            panel_votes.append({"model": model, "status": "failed", "detail": rec.get("error") or "no_output"})
            continue
        verdict = str(parsed.get("verdict") or "").strip().lower()
        risk = str(parsed.get("risk_level") or "").strip().lower()
        if verdict not in ("allow", "ask"):
            panel_votes.append({"model": model, "status": "invalid_vote", "detail": "invalid_verdict"})
            continue
        if risk not in ("low", "medium", "high"):
            panel_votes.append({"model": model, "status": "invalid_vote", "detail": "invalid_risk_level"})
            continue
        valid_records.append((model, verdict, risk))
        panel_votes.append({"model": model, "status": "voted", "verdict": verdict, "risk_level": risk})

    if any(v != "allow" or r != "low" for _, v, r in valid_records):
        return {"status": "needs_human", "reason": "panel_veto", "panel_votes": panel_votes}
    if len(valid_records) < ae_cfg.panel_min_votes:
        return {"status": "needs_human", "reason": "panel_quorum_not_met", "panel_votes": panel_votes}
    return {
        "status": "auto_proceed",
        "stage": "panel",
        "summary": f"stage=panel({len(valid_records)}/{len(valid_records)}, unanimous_low)",
        "panel_votes": panel_votes,
    }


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


def evaluate_review_packet_auto_ship(
    payload: dict[str, Any],
    last_assistant: str,
    *,
    cwd: Optional[Path],
    cfg: Optional[ProjectConfig],
    ae_cfg: ProceedConfig,
    dec_cfg: DecisionsConfig,
    api_key: Optional[str] = None,
    config_path: Optional[Path] = None,
    transport: Optional[decisions.TransportFn] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Optional[dict[str, Any]]:
    """Verify all deterministic Tier 2/3 safety gates before auto-continuing a Review Packet."""
    if not (ae_cfg.auto_ship_review_packets and cfg is not None and cfg.repo and cwd is not None):
        return None
    repo_root, from_text = _resolve_review_packet_worktree(cwd, last_assistant, cfg)
    if repo_root is None:
        return None
    wt_flag = f" --worktree {repo_root}" if from_text else ""
    for_review_cmd = f"~/Projects/dev-infra/bin/devkit ship-pr --for-review{wt_flag}"
    cleanup_cmd = f"~/Projects/dev-infra/bin/devkit ship-pr{wt_flag} --cleanup-worktree"

    br_proc = runner(
        ["git", "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    branch = (br_proc.stdout or "").strip() if br_proc.returncode == 0 else ""
    if not branch or branch in ("HEAD", cfg.default_branch):
        return None

    dirty_proc = runner(
        ["git", "status", "--porcelain"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if dirty_proc.returncode != 0 or (dirty_proc.stdout or "").strip():
        return None

    base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
    check_base = runner(
        ["git", "rev-parse", "--verify", "--quiet", base_ref],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if check_base.returncode != 0:
        base_ref = cfg.default_branch
        check_local = runner(
            ["git", "rev-parse", "--verify", "--quiet", base_ref],
            cwd=repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
        if check_local.returncode != 0:
            return None

    ahead_proc = runner(
        ["git", "rev-list", "--count", f"{base_ref}..HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if ahead_proc.returncode != 0:
        return None
    try:
        ahead = int((ahead_proc.stdout or "").strip())
    except ValueError:
        return None
    if ahead < 1:
        return None

    local_head_proc = runner(
        ["git", "rev-parse", "HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    remote_head_proc = runner(
        ["git", "rev-parse", "--verify", "--quiet", f"{cfg.ops.remote}/{branch}"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    local_head = (local_head_proc.stdout or "").strip() if local_head_proc.returncode == 0 else ""
    remote_head = (remote_head_proc.stdout or "").strip() if remote_head_proc.returncode == 0 else ""
    if local_head and remote_head and local_head == remote_head:
        return {"status": "already_pushed", "branch": branch}

    names_proc = runner(
        ["git", "diff", "--name-only", f"{base_ref}..HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    numstat_proc = runner(
        ["git", "diff", "--numstat", f"{base_ref}..HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    diff_proc = runner(
        ["git", "diff", f"{base_ref}..HEAD"],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if names_proc.returncode != 0 or numstat_proc.returncode != 0 or diff_proc.returncode != 0:
        return None

    changed_files = [line.strip() for line in (names_proc.stdout or "").splitlines() if line.strip()]
    if not changed_files:
        return None
    test_prefixes = cfg.autofix.test_path_prefixes
    non_test_loc = 0
    for line in (numstat_proc.stdout or "").splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        add_s, del_s, rel = parts[0], parts[1], parts[2]
        if any(rel.startswith(pfx) for pfx in test_prefixes):
            continue
        if add_s.isdigit():
            non_test_loc += int(add_s)
        if del_s.isdigit():
            non_test_loc += int(del_s)
    pr_diff = diff_proc.stdout or ""

    if commit_safety.scan_git_range(repo_root, f"{base_ref}..HEAD", cfg=cfg):
        return None

    hazards = tier1_safety.scan_tier1_hazards(changed_files, pr_diff, [], non_test_loc, cfg)
    has_hazards = bool(
        hazards.get("triggers") or hazards.get("hard_blocks") or hazards.get("block_and_fix_hazards")
    )
    tier = reviewer_worker.classify_pr_risk_tier(changed_files, non_test_loc, [], cfg)
    clean_tier23 = (
        not has_hazards
        and tier in (2, 3)
        and cfg.autofix.auto_ship_enabled_for_tier(tier)
    )
    if clean_tier23 and ae_cfg.enable_stage1_decisions and dec_cfg.enabled:
        sem_gate = decisions.evaluate_pr_safety_gate(
            cfg,
            pr_title=branch,
            pr_diff=pr_diff,
            changed_files=changed_files,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
        )
        if isinstance(sem_gate, dict) and sem_gate.get("upgrade_to_tier1") is True:
            clean_tier23 = False

    if cfg.guards.allow_for_review_handoff:
        if clean_tier23:
            return {
                "status": "auto_proceed",
                "mode": "for_review",
                "tier": tier,
                "changed_files": changed_files,
                "non_test_loc": non_test_loc,
                "branch": branch,
                "worktree": str(repo_root),
                "command": for_review_cmd,
                "reason": (
                    f"[devkit-proceed | for-review | tier={tier}, {len(changed_files)} file(s), {non_test_loc} LOC, 0 hazards] "
                    f"Review Packet cleared deterministic Tier {tier} safety gates (`allow_for_review_handoff=true`). "
                    f"Hand off the verified branch via `{for_review_cmd}` "
                    "(opens/reuses Draft PR labeled `review:needed` with no `/ship`; CI + `devkit reviewer` will verify and auto-merge) "
                    "and report the PR URL."
                ),
            }
        return {
            "status": "auto_proceed",
            "mode": "for_review",
            "tier": tier,
            "changed_files": changed_files,
            "non_test_loc": non_test_loc,
            "branch": branch,
            "worktree": str(repo_root),
            "command": for_review_cmd,
            "reason": (
                f"[devkit-proceed | for-review | tier={tier}, {len(changed_files)} file(s), {non_test_loc} LOC] "
                "Review Packet is commit-safety clean in a linked worktree (`allow_for_review_handoff=true`). "
                f"Hand off the verified branch via `{for_review_cmd}` "
                "(opens/reuses Draft PR labeled `review:needed` with no `/ship` so CI + `devkit reviewer` + `tier1_safety` evaluate it) "
                "and report the PR URL."
            ),
        }

    if not clean_tier23:
        return None

    return {
        "status": "auto_proceed",
        "mode": "cleanup_worktree",
        "tier": tier,
        "changed_files": changed_files,
        "non_test_loc": non_test_loc,
        "branch": branch,
        "worktree": str(repo_root),
        "command": cleanup_cmd,
        "reason": (
            f"[devkit-proceed | auto-ship | tier={tier}, {len(changed_files)} file(s), {non_test_loc} LOC, 0 hazards] "
            f"Review Packet cleared deterministic Tier {tier} safety gates. "
            f"Open the PR via `{cleanup_cmd}` "
            "(without posting owner `/ship`; let CI + `devkit reviewer` verify and auto-merge) and report the PR URL."
        ),
    }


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
    notify_fn: Optional[Callable[..., Any]] = None,
    now: Optional[float] = None,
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

    first_q = str(q_list[0].get("question") or "Pending question")
    # Stage 0: Explicit user pause request and hard owner boundaries in questions/options text.
    if has_explicit_pause_request(str(payload.get("lastUserInput") or "")) is not None:
        _maybe_notify_escalation(
            payload, cfg=cfg, ae_cfg=ae_cfg, reason="explicit_pause", summary=first_q, notify_fn=notify_fn, now=now
        )
        return {"decision": "allow"}
    q_text = json.dumps(q_list)
    boundary = has_hard_owner_boundary_text(q_text)
    if boundary is not None:
        _maybe_notify_escalation(
            payload, cfg=cfg, ae_cfg=ae_cfg, reason=f"owner_boundary:{boundary}", summary=first_q, notify_fn=notify_fn, now=now
        )
        return {"decision": "allow"}

    tx = extract_transcript_context(payload.get("transcriptPath"), max_chars=ae_cfg.max_transcript_chars)
    proj_ctx = load_project_context(cwd)
    prefs = load_preferences_context(ae_cfg, cfg)
    prefs_block = f"Standing Owner Preferences:\n{prefs}\n\n" if prefs else ""
    context = _sanitize_context_paths(
        f"{prefs_block}"
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}\n\n"
        f"Pending ask_question Tool Args:\n{json.dumps(q_list, indent=2)}",
        cfg,
        cwd=cwd,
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
            _maybe_notify_escalation(
                payload, cfg=cfg, ae_cfg=ae_cfg, reason=str(s1.get("reason") or "needs_human"), summary=first_q, notify_fn=notify_fn, now=now
            )
            return {"decision": "allow"}
        if s1["status"] == "auto_proceed":
            return {"decision": "deny", "reason": _format_ask_reason(s1)}

    # Stage 2: Parallel multi-model panel consensus (+ Stage 2.5 Arbiter).
    if ae_cfg.panel_enabled:
        s2 = _stage2_ask_question(q_list, context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            return {"decision": "deny", "reason": _format_ask_reason(s2)}
        _maybe_notify_escalation(
            payload, cfg=cfg, ae_cfg=ae_cfg, reason=str(s2.get("reason") or "needs_human"), summary=first_q, notify_fn=notify_fn, now=now
        )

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
    notify_fn: Optional[Callable[..., Any]] = None,
    now: Optional[float] = None,
) -> dict[str, Any]:
    """Stop hook handler for plain-text questions and Tier 2/3 Review Packets."""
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

    tx = extract_transcript_context(payload.get("transcriptPath"), max_chars=ae_cfg.max_transcript_chars)
    last_assistant = tx["last_assistant_text"]
    tail_summary = last_assistant[-180:]

    # Anti-loop caps.
    exec_num = int(payload.get("executionNum") or 0)
    state_path = _state_file_path(payload)
    t_key = _turn_key(payload)
    used_count = _read_turn_count(state_path, t_key)
    is_rp = has_only_review_packet_boundary(last_assistant[-_REVIEW_PACKET_SCAN_CHARS:])
    if exec_num >= ae_cfg.max_continuations_per_turn or used_count >= ae_cfg.max_continuations_per_turn:
        if is_rp or looks_like_question(last_assistant):
            _maybe_notify_escalation(
                payload, cfg=cfg, ae_cfg=ae_cfg, reason="continuation_cap", summary=tail_summary, notify_fn=notify_fn, now=now
            )
        return {}

    # Upgrade #2: Risk-tier-aware Review Packet auto-ship for clean Tier 2/3 worktrees.
    if is_rp:
        auto_ship = evaluate_review_packet_auto_ship(
            payload,
            last_assistant,
            cwd=cwd,
            cfg=cfg,
            ae_cfg=ae_cfg,
            dec_cfg=dec_cfg,
            api_key=api_key,
            config_path=config_path,
            transport=transport,
            runner=runner,
        )
        if auto_ship is not None:
            if auto_ship.get("status") == "already_pushed":
                return {}
            _write_turn_count(state_path, t_key, used_count + 1)
            return {"decision": "continue", "reason": auto_ship["reason"]}
        _maybe_notify_escalation(
            payload, cfg=cfg, ae_cfg=ae_cfg, reason="review_packet_owner_gate", summary=tail_summary, notify_fn=notify_fn, now=now
        )
        return {}

    if not looks_like_question(last_assistant):
        return {}

    proj_ctx = load_project_context(cwd)
    prefs = load_preferences_context(ae_cfg, cfg)
    prefs_block = f"Standing Owner Preferences:\n{prefs}\n\n" if prefs else ""
    tail_msg = last_assistant[-4000:]
    context = _sanitize_context_paths(
        f"{prefs_block}"
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}\n\n"
        f"Last Assistant Message:\n{tail_msg}",
        cfg,
        cwd=cwd,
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
        if s1["status"] == "not_a_question":
            return {}
        if s1["status"] == "needs_human":
            _maybe_notify_escalation(
                payload, cfg=cfg, ae_cfg=ae_cfg, reason="stage1_needs_human", summary=tail_summary, notify_fn=notify_fn, now=now
            )
            return {}
        if s1["status"] == "auto_proceed":
            decision_out = s1

    if decision_out is None and ae_cfg.panel_enabled:
        s2 = _stage2_stop_question(context, ae_cfg=ae_cfg, cwd=cwd, agy_bin=agy_bin, runner=runner)
        if s2["status"] == "auto_proceed":
            decision_out = s2
        elif s2["status"] == "not_a_question":
            return {}
        else:
            _maybe_notify_escalation(
                payload, cfg=cfg, ae_cfg=ae_cfg, reason=str(s2.get("reason") or "needs_human"), summary=tail_summary, notify_fn=notify_fn, now=now
            )
            return {}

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

    context = _sanitize_context_paths(
        f"Command: {command}\n"
        f"In linked worktree: {in_worktree}\n"
        f"Working directory: {eff_cwd or 'unknown'}\n"
        f"Last user input: {str(payload.get('lastUserInput') or '')[:1000]}",
        loaded_cfg,
        cwd=eff_cwd,
    )
    blocked_rules = _scan_content_rules(context, loaded_cfg)
    if blocked_rules:
        return False, f"Command context failed commit-safety scan ({','.join(blocked_rules)})"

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
        return False, f"Escalated to owner approval ({s2.get('reason', 'panel')})"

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
    owner_approved: bool = False,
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
    """Run explicit on-demand Hybrid 3-Stage evaluation (never bypasses recursion guard or commit-safety)."""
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
    last_assistant = tx["last_assistant_text"].strip()
    eff_question = str(question or "").strip() or last_assistant
    opt_list = [str(o).strip() for o in (options or ()) if str(o).strip()]
    if not eff_question and not opt_list:
        return {"ok": False, "verdict": "needs_human", "stage": "stage0", "reason": "empty_question"}

    combined_prompt_text = f"{eff_question}\n{json.dumps(opt_list)}"
    boundary_hit = has_hard_owner_boundary_text(combined_prompt_text)
    la_tail = last_assistant[-_REVIEW_PACKET_SCAN_CHARS:]
    eff_q_tail = eff_question[-_REVIEW_PACKET_SCAN_CHARS:]
    is_rp_prompt = has_only_review_packet_boundary(eff_q_tail) or has_only_review_packet_boundary(la_tail)
    eff_hint = str(hint or "").strip() or str(tx.get("last_user_proceed_hint") or "").strip()
    eff_owner_approved = bool(owner_approved or tx.get("last_user_owner_proceed"))
    if has_explicit_pause_request(hint) is not None or _has_owner_proceed_negation(hint):
        eff_owner_approved = False

    if eff_owner_approved and (boundary_hit is not None or is_rp_prompt):
        sanitized_prompt = _sanitize_context_paths(combined_prompt_text, cfg, cwd=cwd)
        blocked_rules = _scan_content_rules(sanitized_prompt, cfg)
        if blocked_rules:
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "stage0",
                "reason": _format_commit_safety_reason(blocked_rules),
                "commit_safety_rules": list(blocked_rules),
            }
        if len(opt_list) >= 2:
            matched_opts: list[str] = []
            if eff_hint:
                low_hint = eff_hint.lower()
                matched_opts = [opt for opt in opt_list if low_hint in opt.lower()]
            if len(matched_opts) != 1:
                matched_opts = [opt for opt in opt_list if "(recommended)" in opt.lower()]
            if len(matched_opts) == 1:
                chosen = matched_opts[0]
                selections = [
                    {
                        "question_index": 0,
                        "question": eff_question or "Select the best option.",
                        "selected_options": [chosen],
                    }
                ]
                return {
                    "ok": True,
                    "verdict": "auto_proceed",
                    "stage": "owner_approval",
                    "summary": "owner_approval:option",
                    "selections": selections,
                    "reason": (
                        f"[devkit-proceed | owner_approval:option] Explicit owner approval granted. "
                        f"Selected: {chosen}. Execute without asking again."
                    ),
                }
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "owner_approval",
                "reason": "ambiguous_boundary_options",
            }
        is_pr_boundary = (
            boundary_hit in _REVIEW_PACKET_ALLOWED_BOUNDARIES
            or (boundary_hit is None and is_rp_prompt)
        )
        if is_pr_boundary and cfg is not None:
            rp_source_text = f"{la_tail}\n{eff_q_tail}"
            ship_res = _evaluate_owner_approved_ship_worktrees(
                cwd,
                rp_source_text,
                cfg,
                hint=eff_hint,
                runner=runner,
            )
            if ship_res is not None:
                return ship_res
        hint_suffix = f" (scope: {eff_hint})" if eff_hint else ""
        boundary_label = boundary_hit or "review_packet_gate"
        return {
            "ok": True,
            "verdict": "auto_proceed",
            "stage": "owner_approval",
            "mode": "approve_pending",
            "boundary": boundary_label,
            "hint": eff_hint or None,
            "summary": f"owner_approval:{boundary_label}",
            "answer_text": f"Approved{hint_suffix}: execute the pending action(s) directly.",
            "reason": (
                f"[devkit-proceed | owner_approval:{boundary_label}] Explicit owner approval granted{hint_suffix}. "
                "Execute the pending approved action(s) directly (including posting `/ship` via "
                "`gh pr comment <pr> --repo <owner/repo> --body /ship` or running "
                "`devkit ship-pr --ship --cleanup-worktree [--worktree <path>]` for already-pushed "
                "`--for-review` PR(s), or executing the presented gated command), "
                "while preserving `commit-safety` (0 findings) and primary-checkout hygiene."
            ),
        }

    if (
        has_explicit_pause_request(hint) is None
        and _has_only_allowed_rp_boundaries(combined_prompt_text)
    ):
        rp_candidates: list[str] = []
        if has_only_review_packet_boundary(eff_q_tail):
            rp_candidates.append(eff_q_tail)
        if la_tail and la_tail not in rp_candidates and has_only_review_packet_boundary(la_tail):
            rp_candidates.append(la_tail)
        for rp_candidate in rp_candidates:
            auto_ship = evaluate_review_packet_auto_ship(
                {},
                rp_candidate,
                cwd=cwd,
                cfg=cfg,
                ae_cfg=ae_cfg,
                dec_cfg=dec_cfg,
                api_key=api_key,
                config_path=config_path,
                transport=transport,
                runner=runner,
            )
            if auto_ship is not None:
                if auto_ship.get("status") == "already_pushed":
                    return {
                        "ok": True,
                        "verdict": "needs_human",
                        "stage": "stage0",
                        "reason": "review_packet_already_pushed",
                    }
                return {
                    "ok": True,
                    "verdict": "auto_proceed",
                    "stage": "review_packet_handoff",
                    "mode": auto_ship["mode"],
                    "tier": auto_ship["tier"],
                    "branch": auto_ship["branch"],
                    "worktree": auto_ship.get("worktree"),
                    "summary": f"review_packet:{auto_ship['mode']}:tier{auto_ship['tier']}",
                    "answer_text": auto_ship["command"],
                    "reason": auto_ship["reason"],
                }

    if boundary_hit is not None:
        return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": f"owner_boundary:{boundary_hit}"}

    proj_ctx = load_project_context(cwd)
    prefs = load_preferences_context(ae_cfg, cfg)
    prefs_block = f"Standing Owner Preferences:\n{prefs}\n\n" if prefs else ""
    hint_block = f"\n\nOwner Hint:\n{eff_hint}" if eff_hint else ""
    if len(opt_list) >= 2:
        q_list = [
            {
                "question": eff_question or "Select the best option.",
                "options": opt_list,
                "is_multi_select": bool(is_multi_select),
            }
        ]
        context = _sanitize_context_paths(
            f"{prefs_block}"
            f"Project Context:\n{proj_ctx}\n\n"
            f"Recent Transcript:\n{tx['recent_context']}{hint_block}\n\n"
            f"Pending ask_question Tool Args:\n{json.dumps(q_list, indent=2)}",
            cfg,
            cwd=cwd,
        )
        blocked_rules = _scan_content_rules(context, cfg)
        if blocked_rules:
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": "stage0",
                "reason": _format_commit_safety_reason(blocked_rules),
                "commit_safety_rules": list(blocked_rules),
            }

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
                    "panel_votes": s2.get("panel_votes", []),
                }
            return {
                "ok": True,
                "verdict": "needs_human",
                "stage": s2.get("stage", "panel"),
                "reason": s2.get("reason", "needs_human"),
                "panel_votes": s2.get("panel_votes", []),
            }
        return {"ok": True, "verdict": "needs_human", "stage": "stage0", "reason": "no_evaluator_available"}

    # Plain-text question branch (no >=2 options).
    context = _sanitize_context_paths(
        f"{prefs_block}"
        f"Project Context:\n{proj_ctx}\n\n"
        f"Recent Transcript:\n{tx['recent_context']}{hint_block}\n\n"
        f"Last Assistant Message:\n{eff_question[-4000:]}",
        cfg,
        cwd=cwd,
    )
    blocked_rules = _scan_content_rules(context, cfg)
    if blocked_rules:
        return {
            "ok": True,
            "verdict": "needs_human",
            "stage": "stage0",
            "reason": _format_commit_safety_reason(blocked_rules),
            "commit_safety_rules": list(blocked_rules),
        }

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
                "panel_votes": s2.get("panel_votes", []),
            }
        return {
            "ok": True,
            "verdict": "needs_human",
            "stage": s2.get("stage", "panel"),
            "reason": s2.get("reason", "needs_human"),
            "panel_votes": s2.get("panel_votes", []),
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
                    "fast_panel_models": list(_select_panel_models(ae_cfg, high_stakes=False)),
                    "timeout_seconds": ae_cfg.panel_timeout_seconds,
                    "min_votes": ae_cfg.panel_min_votes,
                    "agy_bin": resolve_agy_bin(),
                },
                "arbiter_enabled": ae_cfg.arbiter_enabled,
                "arbiter_model": ae_cfg.arbiter_model,
                "auto_ship_review_packets": ae_cfg.auto_ship_review_packets,
                "preferences_path": str(resolve_preferences_path(ae_cfg)),
                "notify_on_escalation": ae_cfg.notify_on_escalation,
                "notify_cooldown_seconds": ae_cfg.notify_cooldown_seconds,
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
    p_eval.add_argument(
        "--approve",
        "--owner-approved",
        dest="owner_approved",
        action="store_true",
        help="Treat this evaluation as explicit owner approval for pending gated action(s)",
    )
    p_eval.add_argument("--dry-run", action="store_true")

    p_prefs = sub.add_parser("prefs", help="Show standing proceed preferences")
    p_prefs.add_argument("--path", default=None)

    p_rem = sub.add_parser("remember", help="Record a standing proceed preference rule")
    p_rem.add_argument("rule")
    p_rem.add_argument("--cwd", default=".")
    p_rem.add_argument("--path", default=None)

    p_key = sub.add_parser("setup-key", help="Store Gemini API key in 0600 gemini-decisions.json")
    p_key.add_argument("--from-env", action="store_true")
    p_key.add_argument("--stdin", action="store_true")
    p_key.add_argument("--config", default=None)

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
            ae_cfg, _, cfg = load_proceed_config(cwd)
            tx = extract_transcript_context(args.transcript, max_chars=ae_cfg.max_transcript_chars)
            proj_ctx = load_project_context(cwd)
            prefs = load_preferences_context(ae_cfg, cfg)
            eff_q = str(args.question or "").strip() or tx["last_assistant_text"].strip()
            combined = _sanitize_context_paths(
                f"{prefs}\n{proj_ctx}\n{tx['recent_context']}\n{args.hint}\n{eff_q}\n{json.dumps(opts or [])}",
                cfg,
                cwd=cwd,
            )
            prompt_text = f"{eff_q}\n{json.dumps(opts or [])}"
            boundary = has_hard_owner_boundary_text(prompt_text)
            la_tail = tx["last_assistant_text"][-_REVIEW_PACKET_SCAN_CHARS:]
            rp_eligible = (
                has_explicit_pause_request(args.hint) is None
                and _has_only_allowed_rp_boundaries(prompt_text)
                and (
                    has_only_review_packet_boundary(eff_q[-_REVIEW_PACKET_SCAN_CHARS:])
                    or has_only_review_packet_boundary(la_tail)
                )
            )
            eff_owner_approved = bool(args.owner_approved or tx.get("last_user_owner_proceed"))
            if has_explicit_pause_request(args.hint) is not None or _has_owner_proceed_negation(args.hint):
                eff_owner_approved = False
            blocked_rules = _scan_content_rules(combined, cfg)
            print(
                json.dumps(
                    {
                        "dry_run": True,
                        "ok": True,
                        "owner_boundary": boundary,
                        "owner_approved": eff_owner_approved,
                        "review_packet_handoff_eligible": rp_eligible,
                        "commit_safety_ok": not blocked_rules,
                        "commit_safety_rules": list(blocked_rules),
                        "options_count": len(opts or []),
                    },
                    indent=2,
                )
            )
            return 0 if ((boundary is None or rp_eligible or eff_owner_approved) and not blocked_rules) else 1
        res = evaluate_on_demand(
            question=args.question,
            options=opts,
            is_multi_select=args.multi_select,
            transcript_path=args.transcript,
            hint=args.hint,
            owner_approved=args.owner_approved,
            cwd=cwd,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    if args.cmd == "prefs":
        pref_path = resolve_preferences_path(explicit=Path(args.path) if args.path else None)
        rules: list[str] = []
        exists = pref_path.is_file() and not pref_path.is_symlink()
        if exists:
            try:
                rules = [
                    ln.strip()[2:].strip()
                    for ln in pref_path.read_text(encoding="utf-8", errors="replace").splitlines()
                    if ln.strip().startswith("- ")
                ]
            except OSError:
                rules = []
        print(json.dumps({"path": str(pref_path), "exists": exists, "rules": rules}, indent=2))
        return 0
    if args.cmd == "remember":
        ae_cfg, _, cfg = load_proceed_config(Path(args.cwd).expanduser().resolve())
        res = remember_preference(
            args.rule,
            ae_cfg=ae_cfg,
            cfg=cfg,
            explicit=Path(args.path) if args.path else None,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    if args.cmd == "setup-key":
        cfg_path = Path(args.config).expanduser() if args.config else None
        raw_key: Optional[str] = None
        if args.stdin:
            raw_key = sys.stdin.read().strip()
        elif not args.from_env:
            raw_key = getpass.getpass("Gemini API key (input hidden): ").strip()
        res = setup_decisions_key(from_env=bool(args.from_env and raw_key is None), api_key=raw_key, config_path=cfg_path)
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1
    return 2
