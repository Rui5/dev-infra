"""Safely fast-forward merge, verify, clean up, and optionally push a local branch."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.commit_safety import Finding, scan_git_range
from dev_infra.config import ProjectConfig, load_project_config, matches_any_path

_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _run_git(
    repo: Path,
    args: Sequence[str],
    *,
    text: bool = True,
    check: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(["git", *args], cwd=repo, check=check, capture_output=True, text=text)


def _git_null_paths(
    repo: Path,
    args: Sequence[str],
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[str]:
    raw = _run_git(repo, args, text=False, runner=runner).stdout
    assert isinstance(raw, bytes)
    return [item for item in raw.decode("utf-8", errors="surrogateescape").split("\0") if item]


def _worktree_branches(
    repo: Path,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Path]:
    output = _run_git(repo, ["worktree", "list", "--porcelain"], runner=runner).stdout
    assert isinstance(output, str)
    mapping: dict[str, Path] = {}
    current_path: Optional[Path] = None
    for line in output.splitlines():
        if not line.strip():
            current_path = None
            continue
        if line.startswith("worktree "):
            current_path = Path(line[len("worktree ") :].strip())
        elif line.startswith("branch refs/heads/") and current_path is not None:
            mapping[line[len("branch refs/heads/") :].strip()] = current_path
    return mapping


def run_verify(
    repo: Path,
    cfg: ProjectConfig,
    *,
    tier: str = "1",
    env: Optional[dict[str, str]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[bool, str]:
    """Run the configured verification command for tier 0/1/2."""
    if tier == "none":
        return True, "verification skipped (--verify-tier none)"
    cmd: Optional[tuple[str, ...]]
    if tier == "0":
        cmd = cfg.verify.tier0
    elif tier == "1":
        cmd = cfg.verify.tier1 or cfg.verify.tier0
    elif tier == "2":
        cmd = cfg.verify.tier2 or cfg.verify.tier1 or cfg.verify.tier0
    else:
        raise ValueError(f"Unsupported verify tier: {tier}")
    if not cmd:
        return True, f"no verify command configured for tier {tier}"
    src_dir = repo / "src"
    if src_dir.is_dir():
        run_env = dict(os.environ if env is None else env)
        old_pp = run_env.get("PYTHONPATH", "")
        run_env["PYTHONPATH"] = f"{src_dir.resolve()}:{old_pp}" if old_pp else str(src_dir.resolve())
        proc = runner(list(cmd), cwd=repo, check=False, capture_output=True, text=True, env=run_env)
    elif env is not None:
        proc = runner(list(cmd), cwd=repo, check=False, capture_output=True, text=True, env=dict(env))
    else:
        proc = runner(list(cmd), cwd=repo, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return False, detail[-1000:]
    return True, f"tier {tier} passed ({' '.join(cmd)})"


def land_branch(
    repo: Path,
    branch: str,
    *,
    push: bool = False,
    remote: Optional[str] = None,
    verify_tier: str = "1",
    dry_run: bool = False,
    delete_branch: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Preview or execute a fast-forward merge of branch into clean default_branch."""
    resolved_repo = repo.resolve()
    cfg = load_project_config(resolved_repo)
    base_branch = cfg.default_branch
    target_remote = remote or cfg.ops.remote
    if not _REMOTE_RE.fullmatch(target_remote):
        raise ValueError(f"Invalid remote name: {target_remote}")
    if branch == base_branch:
        raise ValueError(f"Cannot land {base_branch} onto itself")

    current_branch = _run_git(resolved_repo, ["rev-parse", "--abbrev-ref", "HEAD"], runner=runner).stdout.strip()
    if current_branch != base_branch:
        raise ValueError(f"Primary checkout must be on '{base_branch}' (currently '{current_branch}')")

    dirty = _run_git(resolved_repo, ["status", "--porcelain"], runner=runner).stdout.strip()
    if dirty:
        raise ValueError("Primary checkout is dirty; commit or clean before landing")

    wt_map = _worktree_branches(resolved_repo, runner=runner)
    if branch in wt_map and wt_map[branch].resolve() != resolved_repo:
        raise ValueError(f"Branch '{branch}' is still checked out in worktree {wt_map[branch]}; remove worktree first")

    base_sha = _run_git(resolved_repo, ["rev-parse", base_branch], runner=runner).stdout.strip()
    branch_sha = _run_git(resolved_repo, ["rev-parse", f"refs/heads/{branch}"], runner=runner).stdout.strip()

    anc = _run_git(resolved_repo, ["merge-base", "--is-ancestor", base_sha, branch_sha], check=False, runner=runner)
    if anc.returncode != 0:
        raise ValueError(f"Branch '{branch}' cannot fast-forward onto '{base_branch}'; rebase first")

    changed_files = _git_null_paths(resolved_repo, ["diff", "--name-only", "-z", f"{base_sha}..{branch_sha}"], runner=runner)
    high_risk = [p for p in changed_files if matches_any_path(p, cfg.high_risk_paths)]

    findings: list[Finding] = scan_git_range(resolved_repo, f"{base_sha}..{branch_sha}", cfg=cfg)
    if findings:
        raise ValueError(
            "Commit safety failed: " + "; ".join(f"{f.path} [{f.rule}]" for f in findings[:5])
        )

    result: dict[str, Any] = {
        "dry_run": dry_run,
        "branch": branch,
        "base_branch": base_branch,
        "base_sha": base_sha,
        "branch_sha": branch_sha,
        "changed_files": changed_files,
        "high_risk_files": high_risk,
        "pushed": False,
        "deleted_branch": False,
    }
    if dry_run:
        return result

    _run_git(resolved_repo, ["merge", "--ff-only", branch], runner=runner)
    ok, verify_msg = run_verify(resolved_repo, cfg, tier=verify_tier, runner=runner)
    if not ok:
        _run_git(resolved_repo, ["reset", "--hard", base_sha], runner=runner)
        raise ValueError(f"Verification failed after fast-forward (rolled back to {base_sha[:8]}): {verify_msg}")
    result["verify"] = verify_msg

    if push:
        _run_git(resolved_repo, ["push", target_remote, base_branch], runner=runner)
        result["pushed"] = True

    if delete_branch:
        _run_git(resolved_repo, ["branch", "-d", branch], runner=runner)
        result["deleted_branch"] = True

    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Fast-forward land a verified local branch onto default_branch.")
    parser.add_argument("branch", help="Local branch name to fast-forward onto main")
    parser.add_argument("--repo", default=".", help="Primary repository path (default: cwd)")
    parser.add_argument("--push", action="store_true", help="Push default_branch to remote after landing")
    parser.add_argument("--remote", default=None, help="Git remote name (default from config)")
    parser.add_argument("--verify-tier", choices=("0", "1", "2", "none"), default="1")
    parser.add_argument("--dry-run", action="store_true", help="Validate without merging or pushing")
    parser.add_argument("--keep-branch", action="store_true", help="Do not delete local branch after landing")
    args = parser.parse_args(argv)

    try:
        summary = land_branch(
            Path(args.repo),
            args.branch,
            push=args.push,
            remote=args.remote,
            verify_tier=args.verify_tier,
            dry_run=args.dry_run,
            delete_branch=not args.keep_branch,
        )
    except (ValueError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0
