"""Verify, rebase, push, open/reuse a GitHub PR, post /ship, and clean up a linked worktree."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.commit_safety import scan_git_range
from dev_infra.config import load_project_config, matches_any_path, resolve_primary_checkout
from dev_infra.land_branch import run_verify

_REMOTE_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GITHUB_URL_RE = re.compile(
    r"^(?:https?://github\.com/|ssh://git@github\.com/|git@github\.com:)"
    r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def is_linked_worktree(repo: Path) -> bool:
    """Return True when repo uses a gitdir pointer file rather than a primary .git directory."""
    return (repo.resolve() / ".git").is_file()


def resolve_gh_bin(explicit: Optional[str] = None) -> str:
    """Locate the GitHub CLI binary."""
    if explicit:
        return explicit
    found = shutil.which("gh")
    if found:
        return found
    homebrew_gh = Path("/opt/homebrew/bin/gh")
    if homebrew_gh.is_file():
        return str(homebrew_gh)
    raise FileNotFoundError("gh CLI binary not found")


def _run(
    cmd: Sequence[str],
    *,
    cwd: Path,
    check: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> subprocess.CompletedProcess:
    return runner(list(cmd), cwd=cwd, check=check, capture_output=True, text=True)


def _infer_repo_slug(repo: Path, remote: str, runner: Callable[..., subprocess.CompletedProcess]) -> Optional[str]:
    proc = _run(["git", "remote", "get-url", remote], cwd=repo, check=False, runner=runner)
    if proc.returncode != 0:
        return None
    match = _GITHUB_URL_RE.match(proc.stdout.strip())
    return match.group(1) if match else None


def ship_pr(
    worktree: Path,
    *,
    ship: bool = False,
    dry_run: bool = False,
    no_fetch: bool = False,
    cleanup_worktree: bool = False,
    verify_tier: str = "1",
    remote: Optional[str] = None,
    title: Optional[str] = None,
    body: Optional[str] = None,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Verify and ship a linked worktree branch via GitHub PR + optional /ship auto-merge."""
    wt = worktree.resolve()
    if not is_linked_worktree(wt):
        raise ValueError(f"{wt} is not a linked git worktree; refuse to ship from primary checkout")

    primary = resolve_primary_checkout(wt)
    cfg = load_project_config(wt)
    base_branch = cfg.default_branch
    target_remote = remote or cfg.ops.remote
    if not _REMOTE_RE.fullmatch(target_remote):
        raise ValueError(f"Invalid remote name: {target_remote}")

    branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=wt, runner=runner).stdout.strip()
    if branch in ("HEAD", base_branch):
        raise ValueError(f"Linked worktree must be on a feature branch (got '{branch}')")

    dirty = _run(["git", "status", "--porcelain"], cwd=wt, runner=runner).stdout.strip()
    if dirty:
        raise ValueError("Worktree has uncommitted changes; commit before shipping")

    if not no_fetch and not dry_run:
        _run(["git", "fetch", target_remote, base_branch], cwd=wt, runner=runner)

    base_ref = f"{target_remote}/{base_branch}"
    check_ref = _run(["git", "rev-parse", "--verify", "--quiet", base_ref], cwd=wt, check=False, runner=runner)
    if check_ref.returncode != 0:
        base_ref = base_branch

    head_sha = _run(["git", "rev-parse", "HEAD"], cwd=wt, runner=runner).stdout.strip()
    base_sha = _run(["git", "rev-parse", base_ref], cwd=wt, runner=runner).stdout.strip()

    behind = _run(["git", "rev-list", "--count", f"HEAD..{base_ref}"], cwd=wt, runner=runner).stdout.strip()
    ahead = _run(["git", "rev-list", "--count", f"{base_ref}..HEAD"], cwd=wt, runner=runner).stdout.strip()
    if int(ahead) == 0:
        raise ValueError(f"Branch '{branch}' has 0 commits ahead of {base_ref}")

    findings = scan_git_range(wt, f"{base_ref}..HEAD", cfg=cfg)
    if findings:
        raise ValueError(
            "Commit safety failed: " + "; ".join(f"{f.path} [{f.rule}]" for f in findings[:5])
        )

    changed_out = _run(["git", "diff", "--name-only", f"{base_ref}..HEAD"], cwd=wt, runner=runner).stdout
    changed_files = [line.strip() for line in changed_out.splitlines() if line.strip()]
    high_risk = [p for p in changed_files if matches_any_path(p, cfg.high_risk_paths)]

    repo_slug = cfg.repo or _infer_repo_slug(wt, target_remote, runner)

    summary: dict[str, Any] = {
        "dry_run": dry_run,
        "worktree": str(wt),
        "primary": str(primary),
        "repo": repo_slug,
        "branch": branch,
        "base_ref": base_ref,
        "head_sha": head_sha,
        "base_sha": base_sha,
        "ahead": int(ahead),
        "behind": int(behind),
        "changed_files": changed_files,
        "high_risk_files": high_risk,
        "ship_requested": ship,
        "cleanup_worktree": cleanup_worktree,
    }
    if dry_run:
        return summary

    if int(behind) > 0:
        rebase = _run(["git", "rebase", base_ref], cwd=wt, check=False, runner=runner)
        if rebase.returncode != 0:
            _run(["git", "rebase", "--abort"], cwd=wt, check=False, runner=runner)
            raise ValueError(f"Auto-rebase onto {base_ref} failed; resolve conflicts manually")
        summary["rebased"] = True
        summary["head_sha"] = _run(["git", "rev-parse", "HEAD"], cwd=wt, runner=runner).stdout.strip()

    ok, verify_msg = run_verify(wt, cfg, tier=verify_tier, runner=runner)
    if not ok:
        raise ValueError(f"Verification failed before push: {verify_msg}")
    summary["verify"] = verify_msg

    _run(["git", "push", "--force-with-lease", "-u", target_remote, branch], cwd=wt, runner=runner)
    summary["pushed"] = True

    gh = resolve_gh_bin(gh_bin)
    if not repo_slug:
        raise ValueError("Could not determine GitHub owner/repo slug; set 'repo' in .dev-infra.json")

    list_proc = _run(
        [gh, "pr", "list", "--repo", repo_slug, "--head", branch, "--state", "open", "--json", "number,url"],
        cwd=wt,
        runner=runner,
    )
    existing = json.loads(list_proc.stdout or "[]")
    if existing:
        pr_number = int(existing[0]["number"])
        pr_url = str(existing[0]["url"])
    else:
        pr_title = title or _run(["git", "log", "-1", "--pretty=%s"], cwd=wt, runner=runner).stdout.strip()
        pr_body = body or (
            "## 5-Line Review Packet\n\n"
            f"1. **Branch:** `{branch}` ({len(changed_files)} file(s))\n"
            f"2. **Risk:** {'Tier 1 — High Risk' if high_risk else 'Standard'}\n"
            f"3. **Checks:** {verify_msg}; commit-safety passed (0 findings)\n"
            "4. **Manual gates:** None\n"
            "5. **Rollback:** `git revert <merge-commit>`\n"
        )
        create_proc = _run(
            [
                gh,
                "pr",
                "create",
                "--repo",
                repo_slug,
                "--base",
                base_branch,
                "--head",
                branch,
                "--title",
                pr_title,
                "--body",
                pr_body,
            ],
            cwd=wt,
            runner=runner,
        )
        pr_url = create_proc.stdout.strip().splitlines()[-1]
        num_match = re.search(r"/pull/(\d+)\b", pr_url)
        pr_number = int(num_match.group(1)) if num_match else 0

    summary["pr_number"] = pr_number
    summary["pr_url"] = pr_url

    if ship and pr_number:
        _run([gh, "pr", "comment", str(pr_number), "--repo", repo_slug, "--body", "/ship"], cwd=wt, runner=runner)
        summary["ship_comment_posted"] = True

    if cleanup_worktree:
        _run(["git", "worktree", "remove", str(wt)], cwd=primary, runner=runner)
        summary["worktree_removed"] = True

    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify, push, open/reuse PR, and optionally post /ship from a worktree.")
    parser.add_argument("--worktree", default=".", help="Linked worktree path (default: cwd)")
    parser.add_argument("--ship", action="store_true", help="Post /ship comment to trigger serialized auto-merge")
    parser.add_argument("--dry-run", action="store_true", help="Preview offline without mutating git or GitHub")
    parser.add_argument("--no-fetch", action="store_true", help="Skip git fetch (useful offline)")
    parser.add_argument("--cleanup-worktree", action="store_true", help="Remove linked worktree after opening/shipping PR")
    parser.add_argument("--verify-tier", choices=("0", "1", "2", "none"), default="1")
    parser.add_argument("--remote", default=None)
    parser.add_argument("--title", default=None)
    parser.add_argument("--body", default=None)
    args = parser.parse_args(argv)

    try:
        summary = ship_pr(
            Path(args.worktree),
            ship=args.ship,
            dry_run=args.dry_run,
            no_fetch=args.no_fetch,
            cleanup_worktree=args.cleanup_worktree,
            verify_tier=args.verify_tier,
            remote=args.remote,
            title=args.title,
            body=args.body,
        )
    except (ValueError, FileNotFoundError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, indent=2))
    return 0
