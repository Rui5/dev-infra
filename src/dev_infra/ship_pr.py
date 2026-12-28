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

from dev_infra import auto_heal, smoke
from dev_infra.commit_safety import scan_git_range
from dev_infra.config import ProjectConfig, load_project_config, matches_any_path, resolve_primary_checkout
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


_SAFE_FOR_REVIEW_BOOL_FLAGS = frozenset({"--for-review", "--dry-run", "--no-fetch"})
_SAFE_FOR_REVIEW_VALUE_FLAGS = frozenset({"--worktree", "--title", "--body"})
_ALLOWED_FOR_REVIEW_VERIFY_TIERS = frozenset({"0", "1", "2"})


def is_safe_for_review_ship_pr(devkit_args: Sequence[str]) -> bool:
    """Return True only for strict `devkit ship-pr --for-review` handoff invocations."""
    if not devkit_args or devkit_args[0] != "ship-pr":
        return False
    args = list(devkit_args[1:])
    saw_for_review = False
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in _SAFE_FOR_REVIEW_BOOL_FLAGS:
            if tok == "--for-review":
                saw_for_review = True
            idx += 1
            continue
        if tok == "--verify-tier":
            if idx + 1 >= len(args) or args[idx + 1] not in _ALLOWED_FOR_REVIEW_VERIFY_TIERS:
                return False
            idx += 2
            continue
        if tok.startswith("--verify-tier="):
            if tok.partition("=")[2] not in _ALLOWED_FOR_REVIEW_VERIFY_TIERS:
                return False
            idx += 1
            continue
        if tok in _SAFE_FOR_REVIEW_VALUE_FLAGS:
            if idx + 1 >= len(args):
                return False
            idx += 2
            continue
        if any(tok.startswith(f"{f}=") for f in _SAFE_FOR_REVIEW_VALUE_FLAGS):
            idx += 1
            continue
        return False
    return saw_for_review


def extract_for_review_worktree_arg(devkit_args: Sequence[str]) -> Optional[str]:
    """Return the `--worktree` value from a `devkit ship-pr ...` argument list, if present."""
    if not devkit_args or devkit_args[0] != "ship-pr":
        return None
    args = list(devkit_args[1:])
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--worktree":
            return args[idx + 1] if idx + 1 < len(args) else None
        if tok.startswith("--worktree="):
            return tok.partition("=")[2]
        idx += 1
    return None


def is_allowed_for_review_handoff(
    devkit_args: Sequence[str],
    *,
    cfg: Optional[ProjectConfig],
    in_worktree: bool,
    cwd: Optional[Path],
) -> bool:
    """Allow strict `devkit ship-pr --for-review` from a linked worktree or targeting one under worktree_root."""
    if cfg is None or not cfg.guards.allow_for_review_handoff:
        return False
    if not is_safe_for_review_ship_pr(devkit_args):
        return False
    raw_wt = extract_for_review_worktree_arg(devkit_args)
    if raw_wt is None:
        return bool(in_worktree)
    raw_wt = raw_wt.strip()
    if not raw_wt:
        return False
    wt_path = Path(raw_wt).expanduser()
    if not wt_path.is_absolute():
        base = Path(cwd).expanduser() if cwd is not None else cfg.repo_root
        wt_path = base / wt_path
    try:
        resolved = wt_path.resolve()
        wt_root = cfg.paths.worktree_root.expanduser().resolve()
        if resolved == wt_root or not resolved.is_relative_to(wt_root):
            return False
        if not (resolved / ".git").is_file():
            return False
        return resolve_primary_checkout(resolved).resolve() == cfg.repo_root.resolve()
    except (OSError, ValueError):
        return False


def _compute_non_test_loc(
    wt: Path,
    base_ref: str,
    test_path_prefixes: Sequence[str],
    runner: Callable[..., subprocess.CompletedProcess],
) -> int:
    proc = _run(
        ["git", "diff", "--numstat", f"{base_ref}..HEAD"],
        cwd=wt,
        check=False,
        runner=runner,
    )
    if proc.returncode != 0:
        return 0
    total = 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        add_raw, del_raw, path_raw = parts[0], parts[1], parts[2]
        if add_raw == "-" or del_raw == "-":
            continue
        if matches_any_path(path_raw.strip(), test_path_prefixes):
            continue
        try:
            total += int(add_raw) + int(del_raw)
        except ValueError:
            continue
    return total


def ship_pr(
    worktree: Path,
    *,
    ship: bool = False,
    for_review: bool = False,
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
    """Verify and ship a linked worktree branch via GitHub PR + optional /ship or --for-review."""
    if ship and for_review:
        raise ValueError("Cannot combine --ship and --for-review")
    if for_review and not dry_run and verify_tier == "none":
        raise ValueError("--for-review requires verification; --verify-tier none is not allowed")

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
    non_test_loc = _compute_non_test_loc(wt, base_ref, cfg.autofix.test_path_prefixes, runner)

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
        "non_test_loc": non_test_loc,
        "tier2_max_non_test_loc": cfg.autofix.max_non_test_loc,
        "tier1_waiver_max_non_test_loc": cfg.autofix.tier1_waiver_max_non_test_loc,
        "ship_requested": ship,
        "for_review": for_review,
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

    ok, verify_msg = run_verify(
        wt,
        cfg,
        tier=verify_tier,
        env=auto_heal.hermetic_ci_env(),
        runner=runner,
    )
    if not ok:
        raise ValueError(f"Verification failed before push: {verify_msg}")
    summary["verify"] = verify_msg

    if verify_tier != "none" and cfg.verify.smoke:
        sm = smoke.run_smoke(wt, command_only=True, runner=runner)
        if not sm.get("ok"):
            raise ValueError(f"Smoke verification failed before push: {sm.get('detail', 'smoke failed')}")
        summary["smoke"] = str(sm.get("detail") or "smoke passed")

    _run(["git", "push", "--force-with-lease", "-u", target_remote, branch], cwd=wt, runner=runner)
    summary["pushed"] = True

    gh = resolve_gh_bin(gh_bin)
    if not repo_slug:
        raise ValueError("Could not determine GitHub owner/repo slug; set 'repo' in .dev-infra.json")

    list_proc = _run(
        [gh, "pr", "list", "--repo", repo_slug, "--head", branch, "--state", "open", "--json", "number,url,labels"],
        cwd=wt,
        runner=runner,
    )
    existing = json.loads(list_proc.stdout or "[]")
    if existing:
        pr_number = int(existing[0]["number"])
        pr_url = str(existing[0]["url"])
        existing_labels = {
            lbl["name"] if isinstance(lbl, dict) else str(lbl)
            for lbl in (existing[0].get("labels") or [])
        }
    else:
        existing_labels = set()
        pr_title = title or _run(["git", "log", "-1", "--pretty=%s"], cwd=wt, runner=runner).stdout.strip()
        if for_review:
            pr_body = body or (
                "## 5-Line Review Packet\n\n"
                f"1. **Branch:** `{branch}` ({len(changed_files)} file(s), {non_test_loc} non-test LOC)\n"
                f"2. **Risk:** {'Tier 1 — High Risk (subject to 5-gate tier:1-safe evaluation)' if high_risk else 'Standard / Tier 2-3 candidate'}\n"
                f"3. **Checks:** {verify_msg}; commit-safety passed (0 findings)\n"
                "4. **Manual gates:** Handed off via `--for-review` Draft PR to `devkit reviewer` + CI + Tier 1–3 safety gates (no `/ship` posted)\n"
                "5. **Rollback:** `git revert <merge-commit>`\n"
            )
        else:
            pr_body = body or (
                "## 5-Line Review Packet\n\n"
                f"1. **Branch:** `{branch}` ({len(changed_files)} file(s))\n"
                f"2. **Risk:** {'Tier 1 — High Risk' if high_risk else 'Standard'}\n"
                f"3. **Checks:** {verify_msg}; commit-safety passed (0 findings)\n"
                "4. **Manual gates:** None\n"
                "5. **Rollback:** `git revert <merge-commit>`\n"
            )
        create_cmd = [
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
        ]
        if for_review:
            create_cmd.append("--draft")
        create_proc = _run(create_cmd, cwd=wt, runner=runner)
        pr_url = create_proc.stdout.strip().splitlines()[-1]
        num_match = re.search(r"/pull/(\d+)\b", pr_url)
        pr_number = int(num_match.group(1)) if num_match else 0

    summary["pr_number"] = pr_number
    summary["pr_url"] = pr_url

    if for_review and pr_number:
        edit_cmd = [gh, "pr", "edit", str(pr_number), "--repo", repo_slug, "--add-label", "review:needed"]
        if "review:changes-requested" in existing_labels:
            edit_cmd.extend(["--remove-label", "review:changes-requested"])
        _run(edit_cmd, cwd=wt, runner=runner)
        summary["review_handoff"] = True
        summary["review_label_added"] = True
        summary["draft"] = not existing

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
    parser.add_argument(
        "--for-review",
        action="store_true",
        help="Push verified worktree branch as a Draft PR labeled review:needed (no /ship)",
    )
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
            for_review=args.for_review,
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
