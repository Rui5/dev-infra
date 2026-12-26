"""Outbound 30-60s event dispatcher waking coder and reviewer workers without open ports."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import time
from typing import Any, Callable, Optional, Sequence

from dev_infra import auto_heal, autofix_worker, incidents, reviewer_worker, roadmap_sync, scout, tier1_safety
from dev_infra.config import ProjectConfig, default_config_for_repo, load_project_config, matches_any_path
from dev_infra.fs import (
    LockBusy,
    atomic_private_json,
    exclusive_lock,
    private_directory,
    read_private,
    secure_service_log,
    write_exec_wrapper,
    write_launch_agent_plist,
)
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/dispatch"
    return log_dir, log_dir / "status.json", log_dir / "dispatch.lock"


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, status_path, _ = state_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def _read_dispatch_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _is_main_ci_escalated(
    cfg: ProjectConfig,
    dispatch_state: dict[str, Any],
    head_sha: str,
) -> bool:
    sha = (head_sha or "").strip()
    if not sha:
        return False
    escalated = dispatch_state.get("main_heal_escalated")
    if isinstance(escalated, dict) and sha in escalated:
        return True
    return autofix_worker.is_main_ci_escalated(cfg, sha)


def _mark_main_ci_escalated(
    cfg: ProjectConfig,
    state_path: Path,
    dispatch_state: dict[str, Any],
    head_sha: str,
    *,
    reason: str,
    workflow_name: str = "",
    run_id: str = "",
    incident: Optional[dict[str, Any]] = None,
) -> None:
    sha = (head_sha or "").strip()
    if not sha:
        return
    escalated = dict(dispatch_state.get("main_heal_escalated") or {})
    escalated[sha] = {
        "ts": _now_iso(),
        "reason": reason,
        "workflow": workflow_name,
        "run_id": run_id,
        "incident": incident,
    }
    dispatch_state["main_heal_escalated"] = escalated
    atomic_private_json(state_path, dispatch_state, repo_root=cfg.repo_root)


def _labels_set(obj: dict[str, Any]) -> set[str]:
    return {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (obj.get("labels") or [])}


def _is_authorized_pr(pr: dict[str, Any], cfg: ProjectConfig) -> bool:
    allowed = set(cfg.allowed_authors)
    if not allowed:
        return True
    author = (pr.get("author") or {}).get("login") if isinstance(pr.get("author"), dict) else pr.get("author")
    head_branch = str(pr.get("headRefName") or "")
    return author in allowed or head_branch.startswith(("autofix/", "coder/"))


def _inspect_pr_checks(
    gh: str,
    repo_slug: str,
    head_sha: str,
    required_check: str,
    cwd: Path,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
    *,
    cfg: Optional[ProjectConfig] = None,
) -> tuple[str, str]:
    """Inspect all check-runs for head_sha with scrubbed failure log excerpts."""
    active_cfg = cfg if cfg is not None else default_config_for_repo(cwd)
    return auto_heal.inspect_all_pr_checks(
        gh,
        repo_slug,
        head_sha,
        required_check,
        cwd,
        active_cfg,
        runner=runner,
    )


def try_auto_merge_pr(
    cfg: ProjectConfig,
    pr: dict[str, Any],
    *,
    dry_run: bool = False,
    required_check: str = "tier0-ci",
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Client-side fallback enforcing identical Tier 2/3 auto-ship invariants before squash-merging."""
    if not cfg.repo:
        return {"merged": False, "reason": "no_repo"}
    pr_num = int(pr.get("number") or 0)
    labels = _labels_set(pr)
    if autofix_worker.REVIEW_PASSED not in labels:
        return {"merged": False, "reason": "missing_review_passed"}
    for forbidden in ("risk:high", autofix_worker.AUTO_NEEDS_HUMAN, autofix_worker.REVIEW_CHANGES_REQUESTED):
        if forbidden in labels:
            return {"merged": False, "reason": f"forbidden_label:{forbidden}"}

    if autofix_worker.TIER3_LABEL in labels and cfg.autofix.auto_ship_enabled_for_tier(3):
        tier_label = "3"
        max_loc = cfg.autofix.tier3_max_non_test_loc
    elif autofix_worker.TIER2_LABEL in labels and cfg.autofix.auto_ship_enabled_for_tier(2):
        tier_label = "2"
        max_loc = cfg.autofix.max_non_test_loc
    elif autofix_worker.TIER1_SAFE_LABEL in labels and cfg.autofix.tier1_safe_auto_ship:
        tier_label = "1-safe"
        max_loc = cfg.autofix.tier1_waiver_max_non_test_loc
    else:
        return {"merged": False, "reason": "tier_not_enabled"}

    gh = resolve_gh_bin(gh_bin)
    view_proc = runner(
        [
            gh,
            "pr",
            "view",
            str(pr_num),
            "--repo",
            cfg.repo,
            "--json",
            "state,baseRefName,headRefOid,headRepository,headRepositoryOwner,labels,files,comments,isDraft,mergeStateStatus,url",
        ],
        cwd=cfg.repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    full = json.loads(view_proc.stdout or "{}")
    if full.get("state") != "OPEN":
        return {"merged": False, "reason": "not_open"}
    if full.get("baseRefName") != cfg.default_branch:
        return {"merged": False, "reason": "unexpected_base"}
    expected_owner, _, expected_repo = cfg.repo.partition("/")
    owner = (full.get("headRepositoryOwner") or {}).get("login")
    repo_name = (full.get("headRepository") or {}).get("name")
    if owner != expected_owner or repo_name != expected_repo:
        return {"merged": False, "reason": "fork_pr_refused"}

    full_labels = _labels_set(full)
    if autofix_worker.REVIEW_PASSED not in full_labels:
        return {"merged": False, "reason": "missing_review_passed"}
    for forbidden in ("risk:high", autofix_worker.AUTO_NEEDS_HUMAN, autofix_worker.REVIEW_CHANGES_REQUESTED):
        if forbidden in full_labels:
            return {"merged": False, "reason": f"forbidden_label:{forbidden}"}

    head_sha = str(full.get("headRefOid") or "")
    marker = f"<!-- devkit-review-passed: sha={head_sha} tier={tier_label}"
    allowed = set(cfg.allowed_authors)

    def _marker_ok(comment: Any) -> bool:
        if not isinstance(comment, dict):
            return False
        if marker not in str(comment.get("body") or ""):
            return False
        if allowed and isinstance(comment.get("author"), dict) and comment["author"].get("login"):
            return comment["author"]["login"] in allowed
        return True

    if not head_sha or not any(_marker_ok(c) for c in (full.get("comments") or [])):
        return {"merged": False, "reason": "missing_matching_marker"}

    non_test_loc = 0
    for f in (full.get("files") or []):
        if not isinstance(f, dict):
            continue
        p = str(f.get("path") or "")
        if tier_label == "1-safe":
            if matches_any_path(p, cfg.never_auto_ship_paths) or tier1_safety.is_sensitive_code_path(
                p, cfg.autofix.test_path_prefixes
            ):
                return {"merged": False, "reason": f"never_auto_ship_path:{p}"}
        elif matches_any_path(p, cfg.high_risk_paths):
            return {"merged": False, "reason": f"high_risk_path:{p}"}
        if not matches_any_path(p, cfg.autofix.test_path_prefixes):
            non_test_loc += int(f.get("additions") or 0) + int(f.get("deletions") or 0)
    if non_test_loc > max_loc:
        return {"merged": False, "reason": "loc_cap_exceeded"}

    check_state, _ = _inspect_pr_checks(
        gh, cfg.repo, head_sha, required_check, cfg.repo_root, runner, cfg=cfg
    )
    if check_state != "SUCCESS":
        return {"merged": False, "reason": f"check_{check_state.lower()}"}

    if dry_run:
        return {"merged": False, "dry_run": True, "pr": pr_num, "tier": tier_label, "state": "would_merge"}

    if full.get("isDraft"):
        runner([gh, "pr", "ready", str(pr_num), "--repo", cfg.repo], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
    if full.get("mergeStateStatus") == "BEHIND":
        runner(
            [gh, "api", "-X", "PUT", f"repos/{cfg.repo}/pulls/{pr_num}/update-branch", "-f", f"expected_head_sha={head_sha}"],
            cwd=cfg.repo_root,
            check=False,
            capture_output=True,
            text=True,
        )
        return {"merged": False, "state": "updating_branch", "pr": pr_num, "tier": tier_label}

    merge_proc = runner(
        [gh, "pr", "merge", str(pr_num), "--repo", cfg.repo, "--squash", "--delete-branch", "--match-head-commit", head_sha],
        cwd=cfg.repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if merge_proc.returncode != 0:
        return {"merged": False, "state": "merge_failed", "pr": pr_num, "detail": (merge_proc.stderr or merge_proc.stdout).strip()[-240:]}

    send_ops_notification(
        f"Auto-merged PR #{pr_num} (Tier {tier_label}).",
        project=cfg.project,
        source="dispatch",
        severity="info",
        url=str(full.get("url") or f"https://github.com/{cfg.repo}/pull/{pr_num}"),
        repo=cfg.repo,
        target_kind="pr",
        target_number=pr_num,
        runner=runner,
    )
    return {"merged": True, "state": "merged", "pr": pr_num, "tier": tier_label, "sha": head_sha}


def run_once(
    repo: Path,
    *,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    reviewer_fn: Callable[..., dict[str, Any]] = reviewer_worker.run_once,
    revision_fn: Callable[..., dict[str, Any]] = autofix_worker.run_pr_revision,
    coder_fn: Callable[..., dict[str, Any]] = autofix_worker.run_once,
    self_heal_fn: Optional[Callable[..., dict[str, Any]]] = None,
    main_heal_fn: Optional[Callable[..., dict[str, Any]]] = None,
    scout_fn: Optional[Callable[..., dict[str, Any]]] = None,
    auto_merge_fn: Optional[Callable[..., dict[str, Any]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Poll GitHub outbound and dispatch exactly one highest-priority task."""
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            gh = resolve_gh_bin(gh_bin)
            prs_proc = runner(
                [
                    gh,
                    "pr",
                    "list",
                    "--repo",
                    cfg.repo,
                    "--state",
                    "open",
                    "--json",
                    "number,headRefName,headRefOid,labels,author,isDraft,mergeStateStatus,baseRefName,headRepository,headRepositoryOwner,url",
                ],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            prs = sorted(json.loads(prs_proc.stdout or "[]"), key=lambda x: int(x.get("number", 0)))
            rev_state_path = reviewer_worker.state_paths(cfg)[1]
            reviewed_map: dict[str, str] = {}
            if rev_state_path.exists():
                try:
                    reviewed_map = dict(json.loads(read_private(rev_state_path)).get("reviewed_shas") or {})
                except (OSError, ValueError):
                    reviewed_map = {}

            # Priority 0: review:passed PR with auto-ship enabled (self-heal dirty/CI or fallback auto-merge)
            merge_impl = auto_merge_fn or try_auto_merge_pr
            for pr in prs:
                labels = _labels_set(pr)
                pr_num = int(pr.get("number", 0))
                sha = str(pr.get("headRefOid") or "")
                if (
                    autofix_worker.REVIEW_PASSED not in labels
                    or autofix_worker.AUTO_NEEDS_HUMAN in labels
                    or "risk:high" in labels
                ):
                    continue
                tier_enabled = (
                    (autofix_worker.TIER3_LABEL in labels and cfg.autofix.auto_ship_enabled_for_tier(3))
                    or (autofix_worker.TIER2_LABEL in labels and cfg.autofix.auto_ship_enabled_for_tier(2))
                    or (autofix_worker.TIER1_SAFE_LABEL in labels and cfg.autofix.tier1_safe_auto_ship)
                )
                if not tier_enabled:
                    continue
                if pr.get("mergeStateStatus") == "DIRTY" and self_heal_fn is not None and _is_authorized_pr(pr, cfg):
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "self_heal", "mode": "rebase", "pr": pr_num, "dry_run": True}
                    out = self_heal_fn(repo, pr_number=pr_num, mode="rebase", gh_bin=gh_bin, runner=runner)
                    status = {"project": cfg.project, "dispatched": "self_heal", "mode": "rebase", "pr": pr_num, "result": out, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                if cfg.autofix.auto_heal_pr_ci and self_heal_fn is not None and _is_authorized_pr(pr, cfg):
                    chk_state, chk_detail = _inspect_pr_checks(
                        gh, cfg.repo, sha, "tier0-ci", cfg.repo_root, runner, cfg=cfg
                    )
                    if chk_state == "FAILURE":
                        if dry_run:
                            return {"project": cfg.project, "dispatched": "self_heal", "mode": "ci_fix", "pr": pr_num, "dry_run": True}
                        out = self_heal_fn(repo, pr_number=pr_num, mode="ci_fix", ci_summary=chk_detail, gh_bin=gh_bin, runner=runner)
                        status = {"project": cfg.project, "dispatched": "self_heal", "mode": "ci_fix", "pr": pr_num, "result": out, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status
                if cfg.autofix.auto_merge_fallback:
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "auto_merge", "pr": pr_num, "dry_run": True}
                    out = merge_impl(cfg, pr, dry_run=False, gh_bin=gh_bin, runner=runner)
                    if out.get("merged") or out.get("state") == "updating_branch":
                        status = {"project": cfg.project, "dispatched": "auto_merge", "pr": pr_num, "result": out, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status

            # Priority 1: unreviewed PR labeled review:needed
            for pr in prs:
                labels = _labels_set(pr)
                pr_num = int(pr.get("number", 0))
                sha = str(pr.get("headRefOid") or "")
                if (
                    autofix_worker.REVIEW_NEEDED in labels
                    and autofix_worker.AUTO_NEEDS_HUMAN not in labels
                    and _is_authorized_pr(pr, cfg)
                    and reviewed_map.get(str(pr_num)) != sha
                ):
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "reviewer", "pr": pr_num, "dry_run": True}
                    out = reviewer_fn(repo, pr_override=pr_num, gh_bin=gh_bin, runner=runner)
                    status = {"project": cfg.project, "dispatched": "reviewer", "pr": pr_num, "result": out, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status

            # Priority 2: open bot/allowed PR with merge conflicts or failing CI
            if self_heal_fn is not None:
                for pr in prs:
                    labels = _labels_set(pr)
                    pr_num = int(pr.get("number", 0))
                    if autofix_worker.AUTO_NEEDS_HUMAN in labels or not _is_authorized_pr(pr, cfg):
                        continue
                    if pr.get("mergeStateStatus") == "DIRTY":
                        if dry_run:
                            return {"project": cfg.project, "dispatched": "self_heal", "mode": "rebase", "pr": pr_num, "dry_run": True}
                        out = self_heal_fn(repo, pr_number=pr_num, mode="rebase", gh_bin=gh_bin, runner=runner)
                        status = {"project": cfg.project, "dispatched": "self_heal", "mode": "rebase", "pr": pr_num, "result": out, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status
                    if cfg.autofix.auto_heal_pr_ci and autofix_worker.REVIEW_CHANGES_REQUESTED not in labels:
                        chk_state, chk_detail = _inspect_pr_checks(
                            gh,
                            cfg.repo,
                            str(pr.get("headRefOid") or ""),
                            "tier0-ci",
                            cfg.repo_root,
                            runner,
                            cfg=cfg,
                        )
                        if chk_state == "FAILURE":
                            if dry_run:
                                return {"project": cfg.project, "dispatched": "self_heal", "mode": "ci_fix", "pr": pr_num, "dry_run": True}
                            out = self_heal_fn(repo, pr_number=pr_num, mode="ci_fix", ci_summary=chk_detail, gh_bin=gh_bin, runner=runner)
                            status = {"project": cfg.project, "dispatched": "self_heal", "mode": "ci_fix", "pr": pr_num, "result": out, "ts": _now_iso()}
                            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                            return status

            # Priority 2.5: default-branch (main) CI self-heal
            if cfg.autofix.auto_heal_main_ci:
                dispatch_state_path = log_dir / "state.json"
                dispatch_state = _read_dispatch_state(dispatch_state_path)
                runner(
                    ["git", "fetch", cfg.ops.remote, cfg.default_branch],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                main_fail = auto_heal.inspect_default_branch_ci(
                    gh,
                    cfg.repo,
                    cfg.default_branch,
                    cfg.repo_root,
                    cfg,
                    open_prs=prs,
                    runner=runner,
                )
                fail_sha = str(main_fail.get("head_sha") or "").strip() if main_fail is not None else ""
                if main_fail is not None and not (
                    fail_sha and _is_main_ci_escalated(cfg, dispatch_state, fail_sha)
                ):
                    if dry_run:
                        return {
                            "project": cfg.project,
                            "dispatched": "main_ci_heal",
                            "run_id": main_fail["run_id"],
                            "workflow": main_fail["workflow_name"],
                            "head_sha": main_fail["head_sha"],
                            "dry_run": True,
                        }
                    heal_out: Optional[dict[str, Any]] = None
                    if main_heal_fn is not None:
                        try:
                            heal_out = main_heal_fn(
                                repo,
                                run_id=main_fail["run_id"],
                                workflow_name=main_fail["workflow_name"],
                                failing_sha=main_fail["head_sha"],
                                ci_summary=main_fail["failure_summary"],
                                gh_bin=gh_bin,
                                runner=runner,
                            )
                        except Exception as exc:
                            heal_out = {"state": "heal_failed", "error": str(exc)[:300]}
                    if isinstance(heal_out, dict) and (
                        heal_out.get("state") == "already_escalated"
                        or heal_out.get("reason") == "already_escalated"
                    ):
                        _mark_main_ci_escalated(
                            cfg,
                            dispatch_state_path,
                            dispatch_state,
                            fail_sha,
                            reason="already_escalated",
                            workflow_name=main_fail["workflow_name"],
                            run_id=main_fail["run_id"],
                            incident=heal_out.get("incident"),
                        )
                    else:
                        if main_heal_fn is None or heal_out is None or heal_out.get("state") in (
                            "heal_failed",
                            "failed",
                            "needs_human",
                        ):
                            if not (heal_out and heal_out.get("incident_filed")):
                                inc = incidents.file_incident_issue(
                                    cfg,
                                    source="ci_heal",
                                    fingerprint=f"ci-main:{main_fail['workflow_name']}:{main_fail['head_sha'][:7]}",
                                    title=(
                                        f"CI failure on {cfg.default_branch}: "
                                        f"{main_fail['workflow_name'] or 'workflow'} ({main_fail['head_sha'][:7]})"
                                    ),
                                    detail=(
                                        main_fail["failure_summary"]
                                        or f"Workflow run {main_fail['run_id']} failed on {main_fail['head_sha']}."
                                    ),
                                    failing_sha=main_fail["head_sha"],
                                    gh_bin=gh_bin,
                                    runner=runner,
                                )
                                heal_out = dict(heal_out or {"state": "incident_filed"})
                                heal_out["incident"] = inc
                        if main_heal_fn is None:
                            _mark_main_ci_escalated(
                                cfg,
                                dispatch_state_path,
                                dispatch_state,
                                fail_sha,
                                reason="incident_filed",
                                workflow_name=main_fail["workflow_name"],
                                run_id=main_fail["run_id"],
                                incident=heal_out.get("incident") if isinstance(heal_out, dict) else None,
                            )
                        elif isinstance(heal_out, dict) and heal_out.get("state") == "needs_human":
                            _mark_main_ci_escalated(
                                cfg,
                                dispatch_state_path,
                                dispatch_state,
                                fail_sha,
                                reason=str(heal_out.get("reason") or "needs_human"),
                                workflow_name=main_fail["workflow_name"],
                                run_id=main_fail["run_id"],
                                incident=heal_out.get("incident"),
                            )
                        status = {
                            "project": cfg.project,
                            "dispatched": "main_ci_heal",
                            "run_id": main_fail["run_id"],
                            "workflow": main_fail["workflow_name"],
                            "head_sha": main_fail["head_sha"],
                            "result": heal_out,
                            "ts": _now_iso(),
                        }
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status

            # Priority 3: PR labeled review:changes-requested
            for pr in prs:
                labels = _labels_set(pr)
                pr_num = int(pr.get("number", 0))
                if autofix_worker.REVIEW_CHANGES_REQUESTED in labels and autofix_worker.AUTO_NEEDS_HUMAN not in labels:
                    if dry_run:
                        return {"project": cfg.project, "dispatched": "revision", "pr": pr_num, "dry_run": True}
                    out = revision_fn(repo, pr_override=pr_num, gh_bin=gh_bin, runner=runner)
                    status = {"project": cfg.project, "dispatched": "revision", "pr": pr_num, "result": out, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status

            # Priority 4: Proactive roadmap promotion (without dirtying primary checkout) + auto-triage
            roadmap_file = cfg.repo_root / cfg.roadmap.path
            if cfg.autofix.auto_promote_roadmap and roadmap_file.is_file():
                try:
                    parsed = roadmap_sync.parse_roadmap(roadmap_file.read_text(encoding="utf-8"), cfg)
                    if parsed.unlinked_items and not parsed.marker_error:
                        roadmap_sync.create_issues_from_roadmap(
                            cfg.repo_root,
                            apply=not dry_run,
                            write_roadmap=False,
                            gh_bin=gh_bin,
                            runner=runner,
                        )
                except (OSError, ValueError, subprocess.SubprocessError):
                    pass

            issues_proc = runner(
                [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--limit", "100", "--json", "number,title,body,author,labels,state"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            issues = json.loads(issues_proc.stdout or "[]")
            if cfg.autofix.auto_triage_issues:
                autofix_worker.triage_untriaged_issues(
                    cfg.repo_root,
                    issues,
                    cfg,
                    dry_run=dry_run,
                    gh_bin=gh_bin,
                    runner=runner,
                )

            # Priority 5: eligible issue (auto:design or auto:ready)
            selected = autofix_worker.select_eligible_issue(issues, cfg)
            if selected is not None:
                issue, mode = selected
                issue_num = int(issue["number"])
                if dry_run:
                    return {"project": cfg.project, "dispatched": "coder", "issue": issue_num, "mode": mode, "dry_run": True}
                out = coder_fn(repo, issue_override=issue_num, split_review=True, gh_bin=gh_bin, runner=runner)
                status = {"project": cfg.project, "dispatched": "coder", "issue": issue_num, "result": out, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            # Priority 6: idle-time proactive scout
            if cfg.autofix.scout_enabled and scout_fn is not None:
                if dry_run:
                    return {"project": cfg.project, "dispatched": "scout", "dry_run": True}
                out = scout_fn(repo, gh_bin=gh_bin, runner=runner)
                status = {"project": cfg.project, "dispatched": "scout", "result": out, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            status = {"project": cfg.project, "dispatched": None, "state": "idle", "ts": _now_iso()}
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            return status
    except LockBusy:
        return {"project": cfg.project, "dispatched": None, "state": "busy", "ts": _now_iso()}


def install_launch_agent(
    repo: Path,
    *,
    devkit_bin: str,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.dispatch"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-dispatch.sh",
        [devkit_bin, "dispatch", "run", "--repo", str(cfg.repo_root), "--once"],
    )
    log_dir, _, _ = state_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": cfg.autofix.dispatch_interval_seconds,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": True,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Outbound event dispatcher for coder and reviewer workers.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    from dev_infra import design_reviewer

    def _rev(r, **kw):
        return reviewer_worker.run_once(r, arbiter_fn=design_reviewer.run_arbiter, **kw)

    def _revs(r, **kw):
        return autofix_worker.run_pr_revision(r, arbiter_fn=design_reviewer.run_arbiter, **kw)

    def _cod(r, **kw):
        return autofix_worker.run_once(r, design_reviewer_fn=design_reviewer.review_design, **kw)

    def _heal(r, **kw):
        return autofix_worker.run_pr_self_heal(r, **kw)

    def _main_heal(r, **kw):
        return autofix_worker.run_main_ci_self_heal(r, **kw)

    def _sct(r, **kw):
        return scout.run_once(r, **kw)

    if args.once or args.dry_run:
        res = run_once(
            repo,
            dry_run=args.dry_run,
            reviewer_fn=_rev,
            revision_fn=_revs,
            coder_fn=_cod,
            self_heal_fn=_heal,
            main_heal_fn=_main_heal,
            scout_fn=_sct,
        )
        print(json.dumps(res, indent=2))
        return 0

    interval = max(15, cfg.autofix.dispatch_interval_seconds)
    while True:
        run_once(
            repo,
            reviewer_fn=_rev,
            revision_fn=_revs,
            coder_fn=_cod,
            self_heal_fn=_heal,
            main_heal_fn=_main_heal,
            scout_fn=_sct,
        )
        time.sleep(interval)
