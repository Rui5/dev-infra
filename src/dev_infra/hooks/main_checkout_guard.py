"""Antigravity PreToolUse guard blocking direct mutations in a repo's primary main checkout."""

from __future__ import annotations

import json
from pathlib import Path
import shlex
import sys
from typing import Any, Optional

from dev_infra.config import CONFIG_FILENAME, find_repo_root, load_project_config, resolve_primary_checkout

FILE_MUTATION_TOOLS = frozenset(
    {
        "edit_file",
        "write_file",
        "write_to_file",
        "replace_file_content",
        "multi_replace_file_content",
    }
)

MUTATING_GIT_SUBCOMMANDS = frozenset(
    {
        "checkout",
        "switch",
        "commit",
        "add",
        "rm",
        "mv",
        "rebase",
        "merge",
        "cherry-pick",
        "reset",
        "stash",
        "apply",
        "am",
        "restore",
        "clean",
        "revert",
    }
)

_GIT_DIR_VALUE_FLAGS = frozenset({"-C", "--work-tree", "--git-dir"})
_GIT_OTHER_VALUE_FLAGS = frozenset({"-c", "--namespace", "--config-env"})
_SHELL_PREFIX_WRAPPERS = frozenset({"command", "builtin", "noglob", "time"})


def _within_root(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _resolve_dir(raw: str, base: Path) -> Path:
    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = base / candidate
    return candidate.resolve()


def _split_shell_segments(command: str) -> list[list[str]]:
    if not command.strip():
        return []
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|\n")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return [line.split() for line in command.splitlines() if line.strip()]

    segments: list[list[str]] = []
    current: list[str] = []
    for tok in tokens:
        if tok and all(ch in ";&|\n" for ch in tok):
            if current:
                segments.append(current)
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(current)
    return segments


def _extract_git_target_and_subcommand(
    tokens: list[str], *, current_dir: Path
) -> tuple[Optional[str], Path, Optional[Path], Optional[Path]]:
    repo_dir = current_dir
    work_tree_dir: Optional[Path] = None
    git_dir: Optional[Path] = None
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok in _GIT_DIR_VALUE_FLAGS:
            if idx + 1 >= len(tokens):
                return None, repo_dir, work_tree_dir, git_dir
            target = _resolve_dir(tokens[idx + 1], repo_dir)
            if tok == "-C":
                repo_dir = target
            elif tok == "--work-tree":
                work_tree_dir = target
            elif tok == "--git-dir":
                git_dir = target
            idx += 2
            continue
        if tok.startswith("-C") and len(tok) > 2:
            repo_dir = _resolve_dir(tok[2:], repo_dir)
            idx += 1
            continue
        if tok.startswith("--work-tree="):
            work_tree_dir = _resolve_dir(tok.split("=", 1)[1], repo_dir)
            idx += 1
            continue
        if tok.startswith("--git-dir="):
            git_dir = _resolve_dir(tok.split("=", 1)[1], repo_dir)
            idx += 1
            continue
        if tok in _GIT_OTHER_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok, repo_dir, work_tree_dir, git_dir
    return None, repo_dir, work_tree_dir, git_dir


def _repo_has_own_main_guard(primary: Path) -> bool:
    hooks_file = primary / ".agents/hooks.json"
    if not hooks_file.is_file():
        return False
    try:
        data = json.loads(hooks_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(data, dict):
        return False
    return any("main-checkout-guard" in k and (v.get("enabled", True) if isinstance(v, dict) else False) for k, v in data.items())


def _resolve_target_repo(payload: dict[str, Any]) -> Optional[Path]:
    candidates: list[Path] = []
    tool_call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}
    for key in ("Path", "path", "TargetFile", "file_path"):
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            candidates.append(Path(val).expanduser())
    cwd = payload.get("cwd")
    if isinstance(cwd, str) and cwd.strip():
        candidates.append(Path(cwd).expanduser())
    for ws in payload.get("workspacePaths") or []:
        if isinstance(ws, str) and ws.strip():
            candidates.append(Path(ws).expanduser())
    for cand in candidates:
        root = find_repo_root(cand)
        if root is not None:
            return root
    return None


def evaluate_hook(payload: dict[str, Any], *, primary_override: Optional[Path] = None) -> dict[str, Any]:
    """Evaluate a PreToolUse payload and deny mutations inside a protected primary checkout."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {"decision": "allow"}
    tool_name = str(tool_call.get("name") or "")
    args = tool_call.get("args") if isinstance(tool_call.get("args"), dict) else {}

    if primary_override is not None:
        primary = primary_override.resolve()
        worktree_root_hint = f"{primary.parent}/{primary.name}-work"
    else:
        repo_root = _resolve_target_repo(payload)
        if repo_root is None:
            return {"decision": "allow"}
        primary = resolve_primary_checkout(repo_root)
        # Do not collide with repos that already enforce their own repo-local main guard (e.g. Evermind).
        if _repo_has_own_main_guard(primary) and not (primary / CONFIG_FILENAME).is_file():
            return {"decision": "allow"}
        cfg = load_project_config(primary)
        if not cfg.guards.use_global_plugin or not cfg.guards.protect_main_checkout:
            return {"decision": "allow"}
        worktree_root_hint = str(cfg.paths.worktree_root)

    cwd_raw = payload.get("cwd")
    current_dir = Path(cwd_raw).expanduser().resolve() if isinstance(cwd_raw, str) and cwd_raw.strip() else primary

    if tool_name in FILE_MUTATION_TOOLS:
        for key in ("Path", "path", "TargetFile", "file_path"):
            raw_path = args.get(key)
            if isinstance(raw_path, str) and raw_path.strip():
                target = _resolve_dir(raw_path, current_dir)
                if _within_root(target, primary):
                    return {
                        "decision": "deny",
                        "reason": (
                            f"Blocked {tool_name} inside protected primary checkout {primary}. "
                            f"Develop inside a linked worktree under {worktree_root_hint}/<slug> instead."
                        ),
                    }
        return {"decision": "allow"}

    if tool_name == "run_command":
        cmd = str(args.get("CommandLine") or args.get("command") or "")
        sim_dir = current_dir
        for seg in _split_shell_segments(cmd):
            while seg and seg[0] in _SHELL_PREFIX_WRAPPERS:
                seg = seg[1:]
            if not seg:
                continue
            head = Path(seg[0]).name
            if head == "cd" and len(seg) >= 2:
                sim_dir = _resolve_dir(seg[1], sim_dir)
                continue
            if head == "git":
                sub, target_dir, work_tree_dir, git_dir = _extract_git_target_and_subcommand(
                    seg, current_dir=sim_dir
                )
                if sub in MUTATING_GIT_SUBCOMMANDS:
                    effective = work_tree_dir or target_dir
                    if _within_root(effective, primary) or (git_dir is not None and _within_root(git_dir, primary)):
                        return {
                            "decision": "deny",
                            "reason": (
                                f"Blocked mutating 'git {sub}' inside protected primary checkout {primary}. "
                                f"Run inside a linked worktree under {worktree_root_hint}/<slug> instead."
                            ),
                        }
        return {"decision": "allow"}

    return {"decision": "allow"}


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    decision = evaluate_hook(payload if isinstance(payload, dict) else {})
    print(json.dumps(decision))
    return 0
