"""Fail-closed Antigravity PreToolUse allowlist guard for low-risk and worktree dev commands."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Callable, Optional

from dev_infra.config import CONFIG_FILENAME, ProjectConfig, find_repo_root, load_project_config, resolve_primary_checkout
from dev_infra.ship_pr import is_allowed_for_review_handoff

_ALWAYS_BLOCKED_METACHARS = frozenset("|<>(){}`$\n")
_DOUBLE_QUOTE_BLOCKED = frozenset("`$\n")
_SHELL_METACHARS = frozenset(";&|<>(){}`$\n")
_DANGEROUS_GIT_GREP_FLAGS = frozenset({"-O", "--open-files-in-pager", "--no-index", "--ext-grep", "-f", "--file"})
_SAFE_READ_BINS = frozenset({"ls", "pwd", "wc", "head", "tail", "grep", "git", "which", "cat", "stat", "file"})
_WORKTREE_DEV_BINS = frozenset({"pytest", "ruff", "mypy"})
_SAFE_GIT_READ_SUBS = frozenset(
    {"status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "grep", "worktree", "describe", "tag", "fetch"}
)
_WORKTREE_GIT_WRITE_SUBS = frozenset(
    {"add", "commit", "checkout", "switch", "fetch", "rebase", "stash", "restore", "mv", "rm"}
)
_GIT_BRANCH_MUTATING = frozenset({"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"})
_GIT_WORKTREE_SAFE = frozenset({"list"})
_SAFE_GH_READ = {
    "pr": frozenset({"list", "view", "status", "checks", "diff"}),
    "issue": frozenset({"list", "view", "status"}),
    "run": frozenset({"list", "view"}),
}
_SAFE_PYTHON_MODULES = frozenset({"unittest", "py_compile", "json.tool", "pytest"})
_WORKTREE_PYTHON_MODULES = frozenset(
    {"unittest", "py_compile", "json.tool", "pytest", "pip", "venv", "mypy", "ruff", "flake8", "black"}
)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._/@:=,+~%^*?-]+$")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_SAFE_ENV_VALUE_RE = re.compile(r"^[A-Za-z0-9._/@:=,+~%-]*$")


def _repo_has_own_command_guard(primary: Path) -> bool:
    hooks_file = primary / ".agents/hooks.json"
    if not hooks_file.is_file():
        return False
    try:
        data = json.loads(hooks_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    return any("command-guard" in k and (v.get("enabled", True) if isinstance(v, dict) else False) for k, v in data.items())


def _touches_sensitive(tokens: list[str], sensitive_segments: tuple[str, ...]) -> bool:
    sensitive_low = {s.lower() for s in sensitive_segments}
    for tok in tokens:
        norm = tok.replace("\\", "/")
        parts = [p.lower() for p in Path(norm).parts if p not in ("", "/")]
        if any(p in sensitive_low for p in parts):
            return True
        for seg in sensitive_low:
            if seg and seg in norm.lower():
                return True
    return False


def _strip_safe_env_prefixes(tokens: list[str]) -> Optional[list[str]]:
    """Strip leading KEY=VALUE assignments when keys/values are safe; return None if unsafe."""
    idx = 0
    while idx < len(tokens) and _ENV_ASSIGN_RE.fullmatch(tokens[idx]):
        _, _, val = tokens[idx].partition("=")
        if not _SAFE_ENV_VALUE_RE.fullmatch(val):
            return None
        idx += 1
    return tokens[idx:]


def _split_chained_segments(text: str, *, allow_chain: bool = True) -> Optional[list[str]]:
    """Split on unquoted && and ; while enforcing quote-aware metacharacter checks."""
    segments: list[str] = []
    buf: list[str] = []
    quote: Optional[str] = None
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if quote == "'":
            if ch == "\n":
                return None
            buf.append(ch)
            if ch == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if ch in _DOUBLE_QUOTE_BLOCKED:
                return None
            if ch == "\\" and i + 1 < n:
                nxt = text[i + 1]
                if nxt in _DOUBLE_QUOTE_BLOCKED:
                    return None
                buf.append(ch)
                buf.append(nxt)
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                quote = None
            i += 1
            continue
        if ch in _ALWAYS_BLOCKED_METACHARS:
            return None
        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue
        if ch == "&":
            if allow_chain and i + 1 < n and text[i + 1] == "&":
                seg = "".join(buf).strip()
                if not seg:
                    return None
                segments.append(seg)
                buf = []
                i += 2
                continue
            return None
        if ch == ";":
            if not allow_chain:
                return None
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    if quote is not None:
        return None
    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments if segments else None


def _is_safe_worktree_add(rest: list[str], *, cfg: Optional[ProjectConfig], cwd: Optional[Path]) -> bool:
    if not cfg or not rest or rest[0] != "add":
        return False
    args = rest[1:]
    target_raw: Optional[str] = None
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("-b", "-B"):
            idx += 2
            continue
        if tok in ("--detach", "--force", "-f", "--checkout", "--no-checkout", "--track"):
            idx += 1
            continue
        if tok.startswith("-"):
            return False
        target_raw = tok
        break
    if not target_raw:
        return False
    base = Path(cwd).expanduser().resolve() if cwd is not None else cfg.repo_root
    target = Path(target_raw).expanduser()
    if not target.is_absolute():
        target = base / target
    try:
        return target.resolve().is_relative_to(cfg.paths.worktree_root.resolve())
    except (OSError, ValueError):
        return False


def _validate_single_command(
    text: str,
    *,
    cfg: Optional[ProjectConfig],
    in_worktree: bool,
    cwd: Optional[Path],
) -> tuple[bool, str]:
    try:
        tokens = shlex.split(text)
    except ValueError:
        return False, "Malformed shell quoting"
    if not tokens:
        return False, "Empty token list"

    sensitive = cfg.guards.sensitive_path_segments if cfg else (".ssh", ".gnupg", ".aws", ".env")
    if _touches_sensitive(tokens, sensitive):
        return False, "Command references a sensitive path segment"

    stripped = _strip_safe_env_prefixes(tokens)
    if stripped is None:
        return False, "Unsafe environment assignment requires approval"
    if not stripped:
        return False, "Environment-only command requires approval"
    tokens = stripped

    allow_wt = in_worktree and (cfg is None or cfg.guards.allow_worktree_dev_commands)
    head = Path(tokens[0]).name

    if head in ("rm", "sudo", "launchctl"):
        return False, f"Command '{head}' requires explicit approval"

    if head == "git":
        idx = 1
        while idx < len(tokens):
            tok = tokens[idx]
            if tok == "-C":
                idx += 2
                continue
            if tok.startswith("-C"):
                idx += 1
                continue
            if tok.startswith("-"):
                return False, f"Unsupported top-level git flag: {tok}"
            break
        if idx >= len(tokens):
            return False, "Missing git subcommand"
        sub = tokens[idx]
        rest = tokens[idx + 1 :]
        if sub == "worktree":
            if rest and rest[0] in _GIT_WORKTREE_SAFE:
                return True, "Read-only git worktree list"
            if _is_safe_worktree_add(rest, cfg=cfg, cwd=cwd):
                return True, "Allowed git worktree add inside worktree_root"
            return False, "Only 'git worktree list' and 'add' inside worktree_root are auto-allowed"
        if sub in _SAFE_GIT_READ_SUBS:
            if sub == "branch" and any(a in _GIT_BRANCH_MUTATING for a in rest):
                return False, "Mutating git branch flags require approval"
            if sub == "tag" and any(a in ("-d", "--delete", "-a", "-s", "-f") for a in rest):
                return False, "Mutating git tag flags require approval"
            if sub == "grep" and any(
                a in _DANGEROUS_GIT_GREP_FLAGS or a.startswith(("--open-files-in-pager=", "--file=", "-O"))
                for a in rest
            ):
                return False, "Dangerous git grep flags require approval"
            return True, f"Read-only git {sub}"
        if allow_wt and sub in _WORKTREE_GIT_WRITE_SUBS:
            if sub == "rebase" and any(a in ("--exec", "-x") for a in rest):
                return False, "git rebase --exec requires approval"
            return True, f"Allowed worktree git {sub}"
        return False, f"git {sub} is not in allowlist"

    if head == "gh":
        if len(tokens) >= 3 and tokens[1] in _SAFE_GH_READ and tokens[2] in _SAFE_GH_READ[tokens[1]]:
            return True, f"Read-only gh {tokens[1]} {tokens[2]}"
        return False, "Only read-only gh view/list/status commands are auto-allowed"

    if head == "devkit":
        mutating_flags = {
            "--apply",
            "--install-hook",
            "--register",
            "--load",
            "--unload",
            "--open-pr",
            "--sync-labels",
            "--overwrite",
        }
        if any(f in tokens for f in mutating_flags):
            return False, "Mutating devkit flags require approval"
        if len(tokens) >= 2 and tokens[1] in ("commit-safety", "roadmap-sync", "smoke"):
            return True, f"Read-only devkit {tokens[1]}"
        if len(tokens) >= 3 and tokens[1] == "fleet":
            if tokens[2] in ("status", "discover", "sync"):
                return True, f"Read-only devkit fleet {tokens[2]}"
            if len(tokens) >= 4 and tokens[2] == "defaults" and tokens[3] == "show":
                return True, "Read-only devkit fleet defaults show"
        if len(tokens) >= 3 and tokens[1] == "proceed" and tokens[2] in ("status", "on", "off", "eval", "prefs", "remember"):
            return True, f"Safe devkit proceed {tokens[2]}"
        if is_allowed_for_review_handoff(
            tokens[1:],
            cfg=cfg,
            in_worktree=allow_wt,
            cwd=cwd,
        ):
            return True, "Allowed worktree devkit ship-pr --for-review handoff"
        if len(tokens) >= 3 and tokens[1] in (
            "ship-pr",
            "land-branch",
            "autofix",
            "coder",
            "reviewer",
            "dispatch",
            "scout",
            "autopilot",
            "decisions",
            "deploy-watcher",
            "backup",
            "watchdog",
            "fleet",
            "live-checkout",
            "ops-notify",
        ):
            if tokens[2] == "status" or "--dry-run" in tokens or (tokens[1] == "autopilot" and tokens[2] == "discover"):
                return True, f"Read-only/dry-run devkit {tokens[1]}"
        return False, "Mutating devkit command requires approval"

    if head in ("python3", "python"):
        allowed_mods = _WORKTREE_PYTHON_MODULES if allow_wt else _SAFE_PYTHON_MODULES
        if len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] in allowed_mods:
            return True, f"Safe Python module execution ({tokens[2]})"
        if cfg and len(tokens) >= 2 and tokens[1] in cfg.guards.extra_allowed_scripts:
            if "--apply" not in tokens and "--push" not in tokens:
                return True, f"Configured read-only project script ({tokens[1]})"
        return False, "Unvetted python invocation requires approval"

    allowed_bins = set(_SAFE_READ_BINS)
    if allow_wt:
        allowed_bins.update(_WORKTREE_DEV_BINS)
    if cfg:
        allowed_bins.update(cfg.guards.extra_allowed_binaries)
    if head in allowed_bins:
        if all(_SAFE_SEGMENT_RE.fullmatch(t) for t in tokens[1:]):
            return True, f"Low-risk command ({head})"
        return False, "Unrecognized argument syntax"

    return False, f"Command '{head}' is not in low-risk allowlist"


def is_low_risk_command(
    command: str,
    *,
    cfg: Optional[ProjectConfig] = None,
    in_worktree: bool = False,
    cwd: Optional[Path] = None,
) -> tuple[bool, str]:
    """Return (True, reason) only for vetted low-risk or worktree dev commands; fail closed otherwise."""
    text = command.strip()
    if not text:
        return False, "Empty command"

    allow_wt = in_worktree and (cfg is None or cfg.guards.allow_worktree_dev_commands)
    if allow_wt:
        segments = _split_chained_segments(text)
        if segments is None:
            return False, "Shell metacharacters require explicit approval"
        last_reason = "Allowed worktree command"
        for seg in segments:
            ok, reason = _validate_single_command(seg, cfg=cfg, in_worktree=True, cwd=cwd)
            if not ok:
                return False, reason
            last_reason = reason
        return True, last_reason

    segments = _split_chained_segments(text, allow_chain=False)
    if segments is None or len(segments) != 1:
        return False, "Shell metacharacters require explicit approval"
    return _validate_single_command(segments[0], cfg=cfg, in_worktree=False, cwd=cwd)


def evaluate_hook(
    payload: dict[str, Any],
    *,
    cfg_override: Optional[ProjectConfig] = None,
    proceed_fn: Optional[Callable[..., tuple[bool, str]]] = None,
) -> dict[str, Any]:
    """Evaluate PreToolUse for run_command: allow vetted low-risk commands, otherwise ask."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict) or tool_call.get("name") != "run_command":
        return {"decision": "allow"}
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    command = str(args.get("CommandLine") or args.get("command") or "")

    cwd_raw = payload.get("cwd")
    cwd_path = Path(cwd_raw).expanduser() if isinstance(cwd_raw, str) and cwd_raw.strip() else None
    in_worktree = False

    cfg = cfg_override
    if cfg is None:
        repo_root = find_repo_root(cwd_path) if cwd_path is not None else None
        if repo_root is not None:
            in_worktree = (repo_root / ".git").is_file()
            primary = resolve_primary_checkout(repo_root)
            if _repo_has_own_command_guard(primary) and not (primary / CONFIG_FILENAME).is_file():
                # Defer cleanly to the repo's own command guard.
                return {"decision": "allow"}
            cfg = load_project_config(primary)
            if not cfg.guards.use_global_plugin or not cfg.guards.enable_command_guard:
                return {"decision": "allow"}
    elif cwd_path is not None:
        repo_root = find_repo_root(cwd_path)
        if repo_root is not None:
            in_worktree = (repo_root / ".git").is_file()

    ok, reason = is_low_risk_command(command, cfg=cfg, in_worktree=in_worktree, cwd=cwd_path)
    if ok:
        return {"decision": "allow", "reason": reason}
    evaluator = proceed_fn
    if evaluator is None:
        from dev_infra.hooks import proceed

        evaluator = proceed.evaluate_borderline_command
    try:
        auto_ok, auto_reason = evaluator(
            command,
            payload=payload,
            cfg=cfg,
            in_worktree=in_worktree,
            cwd=cwd_path,
        )
    except Exception:
        auto_ok, auto_reason = False, reason
    if auto_ok:
        return {"decision": "allow", "reason": auto_reason}
    return {"decision": "ask", "reason": reason}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    print(json.dumps(evaluate_hook(payload if isinstance(payload, dict) else {})))
    return 0
