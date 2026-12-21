"""Fail-closed Antigravity PreToolUse allowlist guard for low-risk commands."""

from __future__ import annotations

import json
from pathlib import Path
import re
import shlex
import sys
from typing import Any, Optional

from dev_infra.config import CONFIG_FILENAME, ProjectConfig, find_repo_root, load_project_config, resolve_primary_checkout

_SHELL_METACHARS = frozenset(";&|<>(){}`$\n")
_SAFE_READ_BINS = frozenset({"ls", "pwd", "wc", "head", "tail", "grep", "git", "which", "cat", "stat", "file"})
_SAFE_GIT_READ_SUBS = frozenset(
    {"status", "diff", "log", "show", "branch", "rev-parse", "ls-files", "grep", "worktree", "describe", "tag"}
)
_GIT_BRANCH_MUTATING = frozenset({"-d", "-D", "-m", "-M", "-c", "-C", "--delete", "--move", "--copy"})
_GIT_WORKTREE_SAFE = frozenset({"list"})
_SAFE_GH_READ = {
    "pr": frozenset({"list", "view", "status", "checks", "diff"}),
    "issue": frozenset({"list", "view", "status"}),
    "run": frozenset({"list", "view"}),
}
_SAFE_DEVKIT_SUBS = frozenset({"commit-safety", "roadmap-sync"})
_SAFE_PYTHON_MODULES = frozenset({"unittest", "py_compile", "json.tool", "pytest"})
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._/@:=,+~%^*?-]+$")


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


def is_low_risk_command(command: str, *, cfg: Optional[ProjectConfig] = None) -> tuple[bool, str]:
    """Return (True, reason) only for strictly vetted read-only/test commands; fail closed otherwise."""
    text = command.strip()
    if not text:
        return False, "Empty command"
    if any(ch in _SHELL_METACHARS for ch in text):
        return False, "Shell metacharacters require explicit approval"
    try:
        tokens = shlex.split(text)
    except ValueError:
        return False, "Malformed shell quoting"
    if not tokens:
        return False, "Empty token list"

    sensitive = cfg.guards.sensitive_path_segments if cfg else (".ssh", ".gnupg", ".aws", ".env")
    if _touches_sensitive(tokens, sensitive):
        return False, "Command references a sensitive path segment"

    head = Path(tokens[0]).name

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
        if sub not in _SAFE_GIT_READ_SUBS:
            return False, f"git {sub} is not in read-only allowlist"
        if sub == "branch" and any(a in _GIT_BRANCH_MUTATING for a in rest):
            return False, "Mutating git branch flags require approval"
        if sub == "worktree" and (not rest or rest[0] not in _GIT_WORKTREE_SAFE):
            return False, "Only 'git worktree list' is auto-allowed"
        if sub == "tag" and any(a in ("-d", "--delete", "-a", "-s", "-f") for a in rest):
            return False, "Mutating git tag flags require approval"
        return True, f"Read-only git {sub}"

    if head == "gh":
        if len(tokens) >= 3 and tokens[1] in _SAFE_GH_READ and tokens[2] in _SAFE_GH_READ[tokens[1]]:
            return True, f"Read-only gh {tokens[1]} {tokens[2]}"
        return False, "Only read-only gh view/list/status commands are auto-allowed"

    if head == "devkit":
        if len(tokens) >= 2 and tokens[1] in ("commit-safety", "roadmap-sync", "smoke"):
            if "--apply" in tokens or "--install-hook" in tokens:
                return False, "Mutating devkit flags require approval"
            return True, f"Read-only devkit {tokens[1]}"
        if len(tokens) >= 3 and tokens[1] in ("ship-pr", "land-branch", "autofix", "coder", "reviewer", "dispatch", "deploy-watcher", "backup", "watchdog", "fleet", "live-checkout", "ops-notify"):
            if tokens[2] == "status" or "--dry-run" in tokens:
                return True, f"Read-only/dry-run devkit {tokens[1]}"
        return False, "Mutating devkit command requires approval"

    if head in ("python3", "python"):
        if len(tokens) >= 3 and tokens[1] == "-m" and tokens[2] in _SAFE_PYTHON_MODULES:
            return True, f"Safe Python module execution ({tokens[2]})"
        if cfg and len(tokens) >= 2 and tokens[1] in cfg.guards.extra_allowed_scripts:
            if "--apply" not in tokens and "--push" not in tokens:
                return True, f"Configured read-only project script ({tokens[1]})"
        return False, "Unvetted python invocation requires approval"

    if head in _SAFE_READ_BINS or (cfg and head in cfg.guards.extra_allowed_binaries):
        if all(_SAFE_SEGMENT_RE.fullmatch(t) for t in tokens[1:]):
            return True, f"Low-risk read command ({head})"
        return False, "Unrecognized argument syntax"

    return False, f"Command '{head}' is not in low-risk allowlist"


def evaluate_hook(payload: dict[str, Any], *, cfg_override: Optional[ProjectConfig] = None) -> dict[str, Any]:
    """Evaluate PreToolUse for run_command: allow vetted low-risk commands, otherwise ask."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict) or tool_call.get("name") != "run_command":
        return {"decision": "allow"}
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    command = str(args.get("CommandLine") or args.get("command") or "")

    cfg = cfg_override
    if cfg is None:
        cwd = payload.get("cwd")
        repo_root = find_repo_root(Path(cwd)) if isinstance(cwd, str) and cwd.strip() else None
        if repo_root is not None:
            primary = resolve_primary_checkout(repo_root)
            if _repo_has_own_command_guard(primary) and not (primary / CONFIG_FILENAME).is_file():
                # Defer cleanly to the repo's own command guard.
                return {"decision": "allow"}
            cfg = load_project_config(primary)
            if not cfg.guards.use_global_plugin or not cfg.guards.enable_command_guard:
                return {"decision": "allow"}

    ok, reason = is_low_risk_command(command, cfg=cfg)
    if ok:
        return {"decision": "allow", "reason": reason}
    return {"decision": "ask", "reason": reason}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    print(json.dumps(evaluate_hook(payload if isinstance(payload, dict) else {})))
    return 0
