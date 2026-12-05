"""Antigravity Stop hook validating edited docs/ROADMAP.md offline before ending a turn."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.config import CONFIG_FILENAME, find_repo_root, load_project_config, resolve_primary_checkout
from dev_infra.roadmap_sync import check_roadmap_offline

_ALLOWED_TERMINATION_REASONS = frozenset({"NO_TOOL_CALL", None, ""})


def _run_git(
    cwd: Path,
    args: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(["git", *args], cwd=cwd, check=False, capture_output=True, text=True)


def evaluate_stop_hook(
    payload: dict[str, Any],
    *,
    repo_override: Optional[Path] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Check edited roadmap offline and block stop if commit-safety/markers/unlinked items fail."""
    reason = payload.get("terminationReason")
    if reason not in _ALLOWED_TERMINATION_REASONS:
        return {}

    repo = repo_override
    if repo is None:
        cwd = payload.get("cwd")
        if isinstance(cwd, str) and cwd.strip():
            repo = find_repo_root(Path(cwd))
    if repo is None:
        return {}
    repo = repo.resolve()
    primary = resolve_primary_checkout(repo)
    if not (primary / CONFIG_FILENAME).is_file():
        return {}

    cfg = load_project_config(repo)
    rm_path = repo / cfg.roadmap.path
    if not rm_path.is_file():
        return {}

    status = _run_git(repo, ["status", "--porcelain", "--", cfg.roadmap.path], runner=runner)
    changed = status.returncode == 0 and bool(status.stdout.strip())
    if not changed:
        base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
        diff = _run_git(repo, ["diff", "--name-only", f"{base_ref}..HEAD", "--", cfg.roadmap.path], runner=runner)
        changed = diff.returncode == 0 and bool(diff.stdout.strip())
    if not changed:
        return {}

    baseline: Optional[str] = None
    for ref in (f"{cfg.ops.remote}/{cfg.default_branch}", "HEAD"):
        proc = _run_git(repo, ["show", f"{ref}:{cfg.roadmap.path}"], runner=runner)
        if proc.returncode == 0:
            baseline = proc.stdout
            break

    result = check_roadmap_offline(rm_path.read_text(encoding="utf-8"), cfg, baseline_text=baseline)
    if result["ok"]:
        return {}
    return {
        "decision": "block",
        "reason": f"{cfg.roadmap.path} validation failed: " + "; ".join(result["errors"]),
    }


def main() -> int:
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    out = evaluate_stop_hook(payload if isinstance(payload, dict) else {})
    if out:
        print(json.dumps(out))
    return 0
