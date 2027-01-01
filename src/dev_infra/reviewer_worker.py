"""Strictly read-only adversarial PR Reviewer worker with monotonic convergence ratchet."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Callable, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra import auto_heal, tier1_safety
from dev_infra.autofix_worker import (
    AUTO_NEEDS_HUMAN,
    REVIEW_CHANGES_REQUESTED,
    REVIEW_NEEDED,
    REVIEW_PASSED,
    SafetyViolation,
    TIER1_SAFE_LABEL,
    TIER2_LABEL,
    TIER3_LABEL,
    TYPE_FEATURE,
    _edit_pr_labels,
    _invoke_phase,
    _sanitize_error_comment,
    validate_diff_guardrails,
)
from dev_infra.config import ProjectConfig, load_project_config, matches_any_path
from dev_infra.fs import (
    LockBusy,
    atomic_private_json,
    exclusive_lock,
    is_lock_held,
    private_directory,
    read_private,
    secure_service_log,
    write_exec_wrapper,
    write_launch_agent_plist,
)
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin

BLOCKING_CATEGORIES = frozenset(
    {
        "spec_mismatch",
        "correctness_bug",
        "security_privacy",
        "missing_test",
        "regression",
    }
)
MAX_REVIEWER_INFRA_RETRIES = 2
REVIEW_STATE_START = "<!-- devkit-review-state:start -->"
REVIEW_STATE_END = "<!-- devkit-review-state:end -->"
REVIEW_PASSED_MARKER_FMT = "<!-- devkit-review-passed: sha={sha} tier={tier} round={round} -->"
_REVIEW_PASSED_MARKER_RE = re.compile(
    r"<!--\s*devkit-review-passed:\s*sha=([0-9a-fA-F]+)\s+tier=(1-safe|[123])\b"
)
_STATE_RE = re.compile(
    re.escape(REVIEW_STATE_START) + r"\s*(\{.*?\})\s*" + re.escape(REVIEW_STATE_END),
    re.DOTALL,
)


def _find_matching_passed_tier(
    comments: Sequence[Any],
    head_sha: str,
    cfg: ProjectConfig,
) -> Optional[str]:
    if not head_sha:
        return None
    allowed = set(cfg.allowed_authors)
    for comment in reversed(list(comments or ())):
        if not isinstance(comment, dict):
            continue
        author_obj = comment.get("author")
        login = author_obj.get("login") if isinstance(author_obj, dict) else None
        if allowed and login and login not in allowed:
            continue
        body = str(comment.get("body") or "")
        for match in _REVIEW_PASSED_MARKER_RE.finditer(body):
            if match.group(1) == head_sha:
                return match.group(2)
    return None


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _in_quiet_window(start_hhmm: str, end_hhmm: str, tz_name: str, *, now: Optional[datetime] = None) -> bool:
    current = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo(tz_name))
    cur_min = current.hour * 60 + current.minute
    sh, sm = (int(x) for x in start_hhmm.split(":"))
    eh, em = (int(x) for x in end_hhmm.split(":"))
    s_min, e_min = sh * 60 + sm, eh * 60 + em
    return (s_min <= cur_min < e_min) if s_min <= e_min else (cur_min >= s_min or cur_min < e_min)


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/reviewer"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "reviewer.lock"


def read_status(cfg: ProjectConfig) -> dict[str, Any]:
    _, _, status_path, _ = state_paths(cfg)
    if not status_path.exists():
        return {"project": cfg.project, "state": "never_run"}
    try:
        return json.loads(read_private(status_path))
    except (OSError, ValueError):
        return {"project": cfg.project, "state": "corrupt_status"}


def _read_state(state_path: Path) -> dict[str, Any]:
    if not state_path.exists():
        return {"reviewed_shas": {}}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {"reviewed_shas": {}}
    except (OSError, ValueError):
        return {"reviewed_shas": {}}


def classify_findings(raw_findings: Sequence[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Enforce the closed BLOCKING_CATEGORIES enum in Python; downgrade all else to non_blocking."""
    blocking: list[dict[str, Any]] = []
    non_blocking: list[dict[str, Any]] = []
    for item in raw_findings or ():
        if not isinstance(item, dict):
            continue
        category = str(item.get("category") or "").strip().lower()
        normalized = {
            "id": str(item.get("id") or "").strip(),
            "category": category or "other",
            "summary": str(item.get("summary") or "").strip(),
            "verify": str(item.get("verify") or "").strip(),
            "file": str(item.get("file") or "").strip(),
        }
        if category in BLOCKING_CATEGORIES:
            normalized["severity"] = "blocking"
            blocking.append(normalized)
        else:
            normalized["severity"] = "non_blocking"
            non_blocking.append(normalized)
    return blocking, non_blocking


def render_review_state(state: dict[str, Any]) -> str:
    """Embed machine-readable convergence state inside a PR comment HTML marker block."""
    compact = json.dumps(state, sort_keys=True, separators=(",", ":"))
    return f"{REVIEW_STATE_START}\n{compact}\n{REVIEW_STATE_END}"


def parse_review_state(comments: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Extract the latest convergence state JSON from PR comments."""
    latest: dict[str, Any] = {}
    for comment in comments or ():
        body = str(comment.get("body") or "") if isinstance(comment, dict) else str(comment)
        for match in _STATE_RE.finditer(body):
            try:
                parsed = json.loads(match.group(1))
            except ValueError:
                continue
            if isinstance(parsed, dict):
                latest = parsed
    return latest


def classify_pr_risk_tier(
    changed_files: Sequence[str],
    non_test_loc: int,
    labels: Sequence[str],
    cfg: ProjectConfig,
) -> int:
    """Classify a PR into Tier 1 (high risk), Tier 2 (standard feature), or Tier 3 (low-risk auto-ship)."""
    label_set = set(labels)
    if "risk:high" in label_set:
        return 1
    if any(matches_any_path(p, cfg.high_risk_paths) for p in changed_files):
        return 1
    if non_test_loc > cfg.autofix.max_non_test_loc:
        return 1
    is_feature = TYPE_FEATURE in label_set
    if non_test_loc <= cfg.autofix.tier3_max_non_test_loc and (not is_feature or "risk:low" in label_set):
        return 3
    return 2


def evaluate_review_round(
    prev_state: dict[str, Any],
    round_output: dict[str, Any],
    *,
    head_sha: str,
    max_rounds: int = 5,
    max_stall_rounds: int = 2,
) -> dict[str, Any]:
    """Apply Checklist Locking, blocking enum filtering, oscillation detection, and progress-based stopping."""
    if prev_state and prev_state.get("last_reviewed_sha") == head_sha:
        return {
            "action": "skip_unchanged_sha",
            "reason": "head_sha_already_reviewed",
            "state": dict(prev_state),
            "blocking": list(prev_state.get("open_findings") or []),
            "non_blocking": [],
        }

    prev_round = int(prev_state.get("round", 0)) if prev_state else 0
    next_round = prev_round + 1
    resolved_history = list(prev_state.get("resolved_history") or [])
    reopened_counts = dict(prev_state.get("reopened_counts") or {})
    stall_rounds = int(prev_state.get("stall_rounds", 0)) if prev_state else 0

    if prev_round == 0:
        blocking_raw, non_blocking = classify_findings(round_output.get("findings") or [])
        open_findings: list[dict[str, Any]] = []
        for idx, item in enumerate(blocking_raw, start=1):
            item_copy = dict(item)
            item_copy["id"] = f"F{idx}"
            open_findings.append(item_copy)
        new_state = {
            "round": next_round,
            "last_reviewed_sha": head_sha,
            "open_findings": open_findings,
            "resolved_history": resolved_history,
            "reopened_counts": reopened_counts,
            "stall_rounds": 0,
            "last_open_count": len(open_findings),
        }
        action = "pass" if not open_findings else ("escalate" if next_round >= max_rounds else "request_changes")
        reason = "clean" if action == "pass" else ("max_review_rounds_reached" if action == "escalate" else "blocking_findings")
        return {
            "action": action,
            "reason": reason,
            "state": new_state,
            "blocking": open_findings,
            "non_blocking": non_blocking,
        }

    # Round 2+: strictly Checklist-Locked verification-only + incremental regressions.
    prev_open = list(prev_state.get("open_findings") or [])
    prev_open_by_id = {str(item["id"]): dict(item) for item in prev_open if isinstance(item, dict) and item.get("id")}
    prev_open_count = int(prev_state.get("last_open_count", len(prev_open)))
    updates = round_output.get("checklist_updates") or {}
    if not isinstance(updates, dict):
        updates = {}

    oscillation_hit = False
    for fid, status in updates.items():
        if status == "still_open" and fid in resolved_history:
            reopened_counts[fid] = int(reopened_counts.get(fid, 0)) + 1
            if reopened_counts[fid] >= 2:
                oscillation_hit = True

    remaining: list[dict[str, Any]] = []
    for fid, item in prev_open_by_id.items():
        verdict = str(updates.get(fid, "still_open")).strip().lower()
        if verdict == "resolved":
            if fid not in resolved_history:
                resolved_history.append(fid)
        else:
            remaining.append(item)

    new_reg_blocking, non_blocking = classify_findings(round_output.get("new_regressions") or [])
    all_seen_ids = (
        set(prev_open_by_id.keys())
        | {str(fid) for fid in resolved_history}
        | {str(fid) for fid in reopened_counts.keys()}
    )
    existing_nums = [
        int(m.group(1))
        for fid in all_seen_ids
        for m in [re.fullmatch(r"F(\d+)", fid)]
        if m
    ]
    next_id = max(existing_nums, default=0) + 1
    for reg in new_reg_blocking:
        reg_copy = dict(reg)
        reg_copy["id"] = f"F{next_id}"
        next_id += 1
        remaining.append(reg_copy)

    if len(remaining) == 0:
        stall_rounds = 0
    elif len(remaining) >= prev_open_count:
        stall_rounds += 1
    else:
        stall_rounds = 0

    new_state = {
        "round": next_round,
        "last_reviewed_sha": head_sha,
        "open_findings": remaining,
        "resolved_history": resolved_history,
        "reopened_counts": reopened_counts,
        "stall_rounds": stall_rounds,
        "last_open_count": len(remaining),
    }
    if prev_state.get("arbiter_extended"):
        new_state["arbiter_extended"] = True

    if oscillation_hit:
        return {
            "action": "escalate",
            "reason": "oscillation_reopened",
            "state": new_state,
            "blocking": remaining,
            "non_blocking": non_blocking,
        }
    if not remaining:
        return {
            "action": "pass",
            "reason": "converged",
            "state": new_state,
            "blocking": [],
            "non_blocking": non_blocking,
        }
    if stall_rounds >= max_stall_rounds:
        return {
            "action": "escalate",
            "reason": "stalled_no_progress",
            "state": new_state,
            "blocking": remaining,
            "non_blocking": non_blocking,
        }
    if next_round >= max_rounds:
        return {
            "action": "escalate",
            "reason": "max_review_rounds_reached",
            "state": new_state,
            "blocking": remaining,
            "non_blocking": non_blocking,
        }
    return {
        "action": "request_changes",
        "reason": "progressing",
        "state": new_state,
        "blocking": remaining,
        "non_blocking": non_blocking,
    }


def _format_checklist_comment(result: dict[str, Any], non_blocking: Sequence[dict[str, Any]], summary: str) -> str:
    state = result["state"]
    lines = [
        f"### Reviewer Round {state['round']} — Changes Requested",
        "",
        summary.strip() or "Blocking findings remain open.",
        "",
        "**Blocking Checklist:**",
    ]
    for item in result["blocking"]:
        ver = f" (verify: {item['verify']})" if item.get("verify") else ""
        lines.append(f"- **{item['id']}** `[{item['category']}]`: {item['summary']}{ver}")
    if non_blocking:
        lines.extend(["", "**Non-Blocking Suggestions (will not stall merge):**"])
        for item in non_blocking:
            lines.append(f"- `[{item['category']}]`: {item['summary']}")
    lines.extend(["", render_review_state(state)])
    return "\n".join(lines)


def _select_pr_for_review(prs: Sequence[dict[str, Any]], cfg: ProjectConfig, pr_override: Optional[int]) -> Optional[dict[str, Any]]:
    allowed = set(cfg.allowed_authors)
    candidates: list[tuple[int, dict[str, Any]]] = []
    for pr in prs or ():
        num = int(pr.get("number", 0))
        if pr_override is not None and num != pr_override:
            continue
        labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr.get("labels") or [])}
        if REVIEW_NEEDED not in labels or AUTO_NEEDS_HUMAN in labels:
            continue
        author = (pr.get("author") or {}).get("login") if isinstance(pr.get("author"), dict) else pr.get("author")
        head_branch = str(pr.get("headRefName") or "")
        if allowed and author not in allowed and not head_branch.startswith(("autofix/", "coder/")):
            continue
        candidates.append((num, pr))
    if not candidates:
        return None
    candidates.sort(key=lambda tup: tup[0])
    return candidates[0][1]


def _finalize_review_pass(
    *,
    cfg: ProjectConfig,
    gh: str,
    pr_num: int,
    pr_title: str,
    pr_url: str,
    head_sha: str,
    changed_files: Sequence[str],
    non_test_loc: int,
    labels: Sequence[str],
    state_obj: dict[str, Any],
    summary_suffix: str = "",
    semantic_gate: Optional[dict[str, Any]] = None,
    tier1_analysis: Optional[dict[str, Any]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Post 5-line Review Packet, apply tier label strictly before review:passed, and notify."""
    tier = classify_pr_risk_tier(changed_files, non_test_loc, labels, cfg)
    checks_line = f"read-only `devkit reviewer` passed round {state_obj['round']} (0 blocking findings)"
    if semantic_gate and semantic_gate.get("upgrade_to_tier1") and tier > 1:
        tier = 1
        reasons = ", ".join(str(r) for r in (semantic_gate.get("reasons") or []))
        checks_line = f"{checks_line}; semantic gate escalated to Tier 1 ({reasons})"

    tier1_waived = (
        tier == 1
        and tier1_analysis is not None
        and tier1_analysis.get("decision") == "auto_waive_safe"
    )
    if tier1_waived:
        tier_marker = "1-safe"
        auto_ship = True
        if tier1_analysis.get("decisions") is None and isinstance(tier1_analysis.get("secondary_audit"), dict):
            gate_line = "None (Tier 1 safe waiver: deterministic + dual cross-family adversarial audit cleared)"
        else:
            gate_line = "None (Tier 1 safe waiver: deterministic + adversarial audit + gemini-decision-2 cleared)"
    else:
        tier_marker = str(tier)
        auto_ship = cfg.autofix.auto_ship_enabled_for_tier(tier)
        gate_line = f"None (eligible for Tier {tier} auto-ship)" if auto_ship else "Owner /ship required"

    marker = REVIEW_PASSED_MARKER_FMT.format(sha=head_sha, tier=tier_marker, round=state_obj["round"])
    if summary_suffix:
        checks_line = f"{checks_line} — {summary_suffix}"
    brief_block = f"\n\n{tier1_safety.format_tier1_brief(tier1_analysis)}" if (tier == 1 and tier1_analysis) else ""
    packet = (
        "## 5-Line Review Packet\n\n"
        f"1. **PR #{pr_num}:** {pr_title} ({len(changed_files)} file(s), {non_test_loc} non-test LOC)\n"
        f"2. **Risk tier:** {'Tier 1 (tier:1-safe waived)' if tier1_waived else f'Tier {tier}'}\n"
        f"3. **Checks:** {checks_line}\n"
        f"4. **Manual gates:** {gate_line}\n"
        "5. **Rollback:** `git revert <merge-commit>`"
        f"{brief_block}\n\n"
        f"{marker}\n{render_review_state(state_obj)}"
    )
    runner([gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", packet], cwd=cfg.repo_root, check=True, capture_output=True, text=True)

    # Two-step race-free labeling: set exact tier label before review:passed triggers CI.
    if tier == 3:
        _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER3_LABEL], remove=[TIER2_LABEL, TIER1_SAFE_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
    elif tier == 2:
        _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER2_LABEL], remove=[TIER3_LABEL, TIER1_SAFE_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
    elif tier1_waived:
        _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER1_SAFE_LABEL], remove=[TIER2_LABEL, TIER3_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
    else:
        _edit_pr_labels(gh, cfg.repo, pr_num, remove=[TIER1_SAFE_LABEL, TIER2_LABEL, TIER3_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)

    _edit_pr_labels(
        gh,
        cfg.repo,
        pr_num,
        add=[REVIEW_PASSED],
        remove=[REVIEW_NEEDED, REVIEW_CHANGES_REQUESTED],
        cwd=cfg.repo_root,
        strict=True,
        runner=runner,
    )
    if auto_ship:
        note = (
            f"PR #{pr_num} passed Tier 1 safe waiver (tier:1-safe, auto-ship eligible)."
            if tier1_waived
            else f"PR #{pr_num} passed Tier {tier} review (auto-ship eligible)."
        )
        send_ops_notification(
            note,
            project=cfg.project,
            source="reviewer",
            severity="info",
            url=pr_url,
            repo=cfg.repo,
            target_kind="pr",
            target_number=pr_num,
            runner=runner,
        )
    else:
        focus_suffix = ""
        if tier == 1 and tier1_analysis:
            focus_suffix = f" ({tier1_safety.format_tier1_notify_summary(tier1_analysis)})"
        send_ops_notification(
            f"PR #{pr_num} passed Tier {tier} review; awaiting /ship.{focus_suffix}",
            project=cfg.project,
            source="reviewer",
            severity="action",
            url=pr_url,
            repo=cfg.repo,
            target_kind="pr",
            target_number=pr_num,
            actions=[
                {"label": "Ship", "kind": "pr_comment", "body": "/ship"},
                {"label": "Revise", "kind": "prompt_reply", "add_labels": [REVIEW_CHANGES_REQUESTED], "remove_labels": [REVIEW_PASSED]},
                {"label": "Hold", "kind": "ack"},
            ],
            runner=runner,
        )
    out: dict[str, Any] = {"project": cfg.project, "state": "review_passed", "pr": pr_num, "tier": tier, "sha": head_sha, "ts": _now_iso()}
    if tier1_waived:
        out["tier1_waived"] = True
        out["tier_label"] = TIER1_SAFE_LABEL
    return out


def run_once(
    repo: Path,
    *,
    pr_override: Optional[int] = None,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    arbiter_fn: Optional[Callable[..., dict[str, Any]]] = None,
    decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    tier1_audit_fn: Optional[Callable[..., dict[str, Any]]] = None,
    tier1_secondary_audit_fn: Optional[Callable[..., dict[str, Any]]] = None,
    tier1_decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Inspect one open PR labeled review:needed in a read-only detached worktree."""
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    if _in_quiet_window(cfg.autofix.backup_quiet_start, cfg.autofix.backup_quiet_end, cfg.autofix.timezone):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_quiet_window", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    backup_lock = cfg.paths.data_root / cfg.ops.backup_lock_relpath
    if is_lock_held(backup_lock):
        status = {"project": cfg.project, "state": "deferred", "reason": "backup_in_progress", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            gh = resolve_gh_bin(gh_bin)
            prs_proc = runner(
                [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number,title,headRefName,headRefOid,labels,author,isDraft,url"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            prs = json.loads(prs_proc.stdout or "[]")
            selected = _select_pr_for_review(prs, cfg, pr_override)
            if selected is None:
                status = {"project": cfg.project, "state": "idle", "reason": "no_prs_need_review", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            pr_num = int(selected["number"])
            pr_url = str(selected.get("url") or f"https://github.com/{cfg.repo}/pull/{pr_num}")
            head_sha = str(selected.get("headRefOid") or "")
            head_branch = str(selected.get("headRefName") or "")
            labels = [lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (selected.get("labels") or [])]

            if dry_run:
                return {"project": cfg.project, "state": "dry_run", "pr": pr_num, "head_sha": head_sha}

            wt: Optional[Path] = None
            try:
                view_proc = runner(
                    [gh, "pr", "view", str(pr_num), "--repo", cfg.repo, "--json", "comments,files"],
                    cwd=cfg.repo_root,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                view_data = json.loads(view_proc.stdout or "{}")
                prev_state = parse_review_state(view_data.get("comments") or [])
                files = view_data.get("files") or []
                changed_files = [str(f.get("path") or "") for f in files if isinstance(f, dict) and f.get("path")]
                non_test_loc = sum(
                    (int(f.get("additions") or 0) + int(f.get("deletions") or 0))
                    for f in files
                    if isinstance(f, dict) and not matches_any_path(str(f.get("path") or ""), cfg.autofix.test_path_prefixes)
                )

                if prev_state.get("last_reviewed_sha") == head_sha:
                    def _persist_reviewed() -> None:
                        cur_state = _read_state(state_path)
                        rev_map = dict(cur_state.get("reviewed_shas") or {})
                        rev_map[str(pr_num)] = head_sha
                        cur_state["reviewed_shas"] = rev_map
                        infra_map = dict(cur_state.get("infra_failures") or {})
                        infra_map.pop(f"{pr_num}:{head_sha}", None)
                        cur_state["infra_failures"] = infra_map
                        atomic_private_json(state_path, cur_state, repo_root=cfg.repo_root)

                    passed_tier = _find_matching_passed_tier(view_data.get("comments") or [], head_sha, cfg)
                    if passed_tier is not None and (REVIEW_NEEDED in labels or REVIEW_PASSED not in labels):
                        if passed_tier == "3":
                            _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER3_LABEL], remove=[TIER2_LABEL, TIER1_SAFE_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
                        elif passed_tier == "2":
                            _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER2_LABEL], remove=[TIER3_LABEL, TIER1_SAFE_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
                        elif passed_tier == "1-safe":
                            _edit_pr_labels(gh, cfg.repo, pr_num, add=[TIER1_SAFE_LABEL], remove=[TIER2_LABEL, TIER3_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
                        else:
                            _edit_pr_labels(gh, cfg.repo, pr_num, remove=[TIER1_SAFE_LABEL, TIER2_LABEL, TIER3_LABEL], cwd=cfg.repo_root, strict=True, runner=runner)
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[REVIEW_PASSED],
                            remove=[REVIEW_NEEDED, REVIEW_CHANGES_REQUESTED],
                            cwd=cfg.repo_root,
                            strict=True,
                            runner=runner,
                        )
                        _persist_reviewed()
                        status = {"project": cfg.project, "state": "review_passed_repaired", "pr": pr_num, "tier": passed_tier, "sha": head_sha, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status
                    if prev_state.get("open_findings") and REVIEW_NEEDED in labels and REVIEW_CHANGES_REQUESTED not in labels:
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[REVIEW_CHANGES_REQUESTED],
                            remove=[REVIEW_NEEDED],
                            cwd=cfg.repo_root,
                            strict=True,
                            runner=runner,
                        )
                        _persist_reviewed()
                        status = {"project": cfg.project, "state": "changes_requested_repaired", "pr": pr_num, "sha": head_sha, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status
                    _persist_reviewed()
                    status = {"project": cfg.project, "state": "skipped_unchanged_sha", "pr": pr_num, "sha": head_sha, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status

                # Check out head SHA in detached ephemeral worktree and enforce read-only execution.
                cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
                wt = cfg.paths.worktree_root / f"review-pr-{pr_num}"
                if wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
                runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                runner(["git", "fetch", cfg.ops.remote, head_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                target_ref = head_sha if head_sha else f"{cfg.ops.remote}/{head_branch}"
                runner(["git", "worktree", "add", "--detach", str(wt), target_ref], cwd=cfg.repo_root, check=True, capture_output=True, text=True)

                semantic_gate: Optional[dict[str, Any]] = None
                tier1_analysis: Optional[dict[str, Any]] = None
                eval_res: dict[str, Any] = {}
                try:
                    diff_proc = runner(
                        ["git", "diff", f"{base_ref}...HEAD"],
                        cwd=wt,
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                    pr_diff = diff_proc.stdout if (diff_proc.returncode == 0 and diff_proc.stdout) else ""
                    if not pr_diff:
                        fb_proc = runner(["git", "diff", base_ref], cwd=wt, check=False, capture_output=True, text=True)
                        pr_diff = fb_proc.stdout if fb_proc.returncode == 0 else ""

                    embedded_diff = pr_diff[:24000]
                    sandbox_hint = (
                        "Stay within this worktree; decide from the diff below first and use direct git commands "
                        "without pipes or redirections; never call read_file on .git or external paths. "
                    )
                    if int(prev_state.get("round", 0)) == 0:
                        revise_ctx = str(prev_state.get("owner_revise_context") or "").strip()
                        extra_ctx = f" Owner /revise context to verify thoroughly: {revise_ctx}" if revise_ctx else ""
                        prompt = (
                            f"[PR #{pr_num} | review | round 1]\n"
                            f"Read-only adversarial audit against {base_ref}. Do NOT edit any files.{extra_ctx} "
                            f"{sandbox_hint}"
                            f"Return JSON {{findings:[{{category,summary,verify,file}}],summary}}. "
                            f"Allowed blocking categories: {sorted(BLOCKING_CATEGORIES)}.\n\n"
                            f"Changed files ({len(changed_files)}): {changed_files}\n\n"
                            f"Diff (truncated):\n{embedded_diff}"
                        )
                    else:
                        prompt = (
                            f"[PR #{pr_num} | review | round {int(prev_state.get('round', 0)) + 1}]\n"
                            f"Checklist-locked verification-only review against previous SHA {prev_state.get('last_reviewed_sha')}. "
                            f"Do NOT edit files or raise new style critiques. {sandbox_hint}"
                            f"Existing open findings: {json.dumps(prev_state.get('open_findings') or [])}. "
                            f"Return JSON {{checklist_updates:{{Fid:'resolved'|'still_open'}},new_regressions:[...],summary}}.\n\n"
                            f"Changed files ({len(changed_files)}): {changed_files}\n\n"
                            f"Diff (truncated):\n{embedded_diff}"
                        )
                    review_out = _invoke_phase(wt, cfg, "review", prompt, agy_bin=agy_bin, runner=runner)
                    validate_diff_guardrails(wt, cfg, base_ref=target_ref, phase="design", runner=runner)

                    prd_path = wt / "docs/PRD.md"
                    prd_text = ""
                    if prd_path.is_file():
                        try:
                            prd_text = prd_path.read_text(encoding="utf-8", errors="replace")[:3000]
                        except OSError:
                            prd_text = ""

                    if decisions_fn is not None or (cfg.decisions.enabled and cfg.decisions.enable_pre_ship_gate):
                        from dev_infra import decisions

                        gate_fn = decisions_fn or decisions.evaluate_pr_safety_gate
                        semantic_gate = gate_fn(
                            cfg,
                            pr_title=str(selected.get("title", "")),
                            pr_diff=pr_diff,
                            changed_files=changed_files,
                            prd_text=prd_text,
                        )

                    eval_res = evaluate_review_round(
                        prev_state,
                        review_out,
                        head_sha=head_sha,
                        max_rounds=cfg.autofix.max_review_rounds,
                        max_stall_rounds=cfg.autofix.max_stall_rounds,
                    )
                    if eval_res["action"] == "pass":
                        tentative_tier = classify_pr_risk_tier(changed_files, non_test_loc, labels, cfg)
                        if semantic_gate and semantic_gate.get("upgrade_to_tier1") and tentative_tier > 1:
                            tentative_tier = 1
                        if tentative_tier == 1:
                            tier1_analysis = tier1_safety.evaluate_tier1_pr(
                                wt,
                                cfg,
                                pr_num=pr_num,
                                pr_title=str(selected.get("title", "")),
                                changed_files=changed_files,
                                non_test_loc=non_test_loc,
                                labels=labels,
                                pr_diff=pr_diff,
                                prd_text=prd_text,
                                semantic_gate=semantic_gate,
                                base_ref=target_ref,
                                agy_bin=agy_bin,
                                audit_fn=tier1_audit_fn,
                                secondary_audit_fn=tier1_secondary_audit_fn,
                                decisions_fn=tier1_decisions_fn,
                                runner=runner,
                            )
                finally:
                    if wt is not None and wt.exists():
                        runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

                action = eval_res["action"]

                if action == "pass" and tier1_analysis is not None and tier1_analysis.get("decision") == "block_and_fix":
                    blocked_findings: list[dict[str, Any]] = []
                    for idx, item in enumerate(tier1_analysis.get("blocking_findings") or [], start=1):
                        blocked_findings.append(
                            {
                                "id": f"F{idx}",
                                "category": str(item.get("category") or "security_privacy"),
                                "summary": str(item.get("summary") or "Tier 1 safety hazard"),
                                "file": str(item.get("file") or ""),
                                "verify": "Remove hazard and re-run Tier 1 safety analysis",
                                "severity": "blocking",
                            }
                        )
                    blocked_state = dict(eval_res["state"])
                    blocked_state["open_findings"] = blocked_findings
                    blocked_state["last_open_count"] = len(blocked_findings)
                    body = (
                        f"### Reviewer Round {blocked_state['round']} — Blocked by Tier 1 Safety Gate\n\n"
                        "Concrete safety hazards were detected; routed back to Coder without paging human.\n\n"
                        + "\n".join(
                            f"- **{item['id']}** `[{item['category']}]`: {item['summary']}"
                            + (f" (`{item['file']}`)" if item.get("file") else "")
                            for item in blocked_findings
                        )
                        + f"\n\n{tier1_safety.format_tier1_brief(tier1_analysis)}\n\n"
                        + render_review_state(blocked_state)
                    )
                    runner([gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", body], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
                    _edit_pr_labels(
                        gh,
                        cfg.repo,
                        pr_num,
                        add=[REVIEW_CHANGES_REQUESTED],
                        remove=[REVIEW_NEEDED, TIER1_SAFE_LABEL],
                        cwd=cfg.repo_root,
                        strict=True,
                        runner=runner,
                    )
                    status = {
                        "project": cfg.project,
                        "state": "tier1_blocked_for_fix",
                        "pr": pr_num,
                        "blocking_count": len(blocked_findings),
                        "sha": head_sha,
                        "ts": _now_iso(),
                    }
                elif action == "pass":
                    status = _finalize_review_pass(
                        cfg=cfg,
                        gh=gh,
                        pr_num=pr_num,
                        pr_title=str(selected.get("title", "")),
                        pr_url=pr_url,
                        head_sha=head_sha,
                        changed_files=changed_files,
                        non_test_loc=non_test_loc,
                        labels=labels,
                        state_obj=eval_res["state"],
                        semantic_gate=semantic_gate,
                        tier1_analysis=tier1_analysis,
                        runner=runner,
                    )
                elif action == "request_changes":
                    body = _format_checklist_comment(eval_res, eval_res["non_blocking"], str(review_out.get("summary") or ""))
                    runner([gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", body], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
                    _edit_pr_labels(
                        gh,
                        cfg.repo,
                        pr_num,
                        add=[REVIEW_CHANGES_REQUESTED],
                        remove=[REVIEW_NEEDED],
                        cwd=cfg.repo_root,
                        strict=True,
                        runner=runner,
                    )
                    status = {
                        "project": cfg.project,
                        "state": "changes_requested",
                        "pr": pr_num,
                        "round": eval_res["state"]["round"],
                        "open_blocking": len(eval_res["blocking"]),
                        "ts": _now_iso(),
                    }
                else:
                    arbiter_res: Optional[dict[str, Any]] = None
                    if arbiter_fn is not None:
                        arbiter_res = arbiter_fn(
                            cfg.repo_root,
                            pr_number=pr_num,
                            finding=eval_res["blocking"][0] if eval_res["blocking"] else {},
                            coder_dispute=eval_res["reason"],
                            agy_bin=agy_bin,
                            runner=runner,
                        )
                    arb_resolution = str((arbiter_res or {}).get("resolution") or "").strip().lower()
                    if arbiter_res and arb_resolution == "reviewer_waive":
                        waived_state = dict(eval_res["state"])
                        resolved_hist = list(waived_state.get("resolved_history") or [])
                        for item in eval_res["blocking"]:
                            fid = str(item.get("id") or "")
                            if fid and fid not in resolved_hist:
                                resolved_hist.append(fid)
                        waived_state["open_findings"] = []
                        waived_state["resolved_history"] = resolved_hist
                        waived_state["last_open_count"] = 0
                        waived_state["waived_by_arbiter"] = True
                        waive_note = str(arbiter_res.get("directive") or "waived by arbiter")
                        status = _finalize_review_pass(
                            cfg=cfg,
                            gh=gh,
                            pr_num=pr_num,
                            pr_title=str(selected.get("title", "")),
                            pr_url=pr_url,
                            head_sha=head_sha,
                            changed_files=changed_files,
                            non_test_loc=non_test_loc,
                            labels=labels,
                            state_obj=waived_state,
                            summary_suffix=f"arbiter waived ({waive_note})",
                            semantic_gate=semantic_gate,
                            runner=runner,
                        )
                    elif arbiter_res and arb_resolution == "coder_fix" and not prev_state.get("arbiter_extended"):
                        directive = str(arbiter_res.get("directive") or "Apply arbiter directive")
                        directed_state = dict(eval_res["state"])
                        directed_state["stall_rounds"] = 0
                        directed_state["arbiter_extended"] = True
                        directed_state["round"] = min(
                            int(directed_state["round"]),
                            max(1, cfg.autofix.max_review_rounds - 1),
                        )
                        runner(
                            [
                                gh,
                                "pr",
                                "comment",
                                str(pr_num),
                                "--repo",
                                cfg.repo,
                                "--body",
                                f"**Arbiter Directive:** {directive}\n\n{render_review_state(directed_state)}",
                            ],
                            cwd=cfg.repo_root,
                            check=True,
                            capture_output=True,
                            text=True,
                        )
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[REVIEW_CHANGES_REQUESTED],
                            remove=[REVIEW_NEEDED],
                            cwd=cfg.repo_root,
                            strict=True,
                            runner=runner,
                        )
                        status = {"project": cfg.project, "state": "arbiter_directed", "pr": pr_num, "ts": _now_iso()}
                    else:
                        owner = cfg.allowed_authors[0] if cfg.allowed_authors else ""
                        mention = f"@{owner} " if owner else ""
                        ext_exhausted = bool(arbiter_res and arb_resolution == "coder_fix" and prev_state.get("arbiter_extended"))
                        reason = "arbiter_extension_exhausted" if ext_exhausted else eval_res["reason"]
                        default_q = (
                            f"Review loop halted (arbiter already extended once; {eval_res['reason']})."
                            if ext_exhausted
                            else f"Review loop halted ({eval_res['reason']})."
                        )
                        q = str((arbiter_res or {}).get("owner_question") or default_q)
                        body = f"{mention}{q}\n\n{render_review_state(eval_res['state'])}"
                        runner([gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", body], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[AUTO_NEEDS_HUMAN],
                            remove=[REVIEW_NEEDED],
                            cwd=cfg.repo_root,
                            strict=True,
                            runner=runner,
                        )
                        opts = list((arbiter_res or {}).get("options") or [])
                        actions = [
                            {"label": opt[:24], "kind": "pr_comment", "body": opt, "add_labels": [REVIEW_CHANGES_REQUESTED], "remove_labels": [AUTO_NEEDS_HUMAN]}
                            for opt in opts[:2]
                        ]
                        actions.append({"label": "Reply", "kind": "prompt_reply", "add_labels": [REVIEW_CHANGES_REQUESTED], "remove_labels": [AUTO_NEEDS_HUMAN]})
                        send_ops_notification(
                            f"PR #{pr_num} needs human ({reason}): {q}",
                            project=cfg.project,
                            source="reviewer",
                            severity="action",
                            url=pr_url,
                            repo=cfg.repo,
                            target_kind="pr",
                            target_number=pr_num,
                            actions=actions,
                            runner=runner,
                        )
                        status = {"project": cfg.project, "state": "needs_human", "pr": pr_num, "reason": reason, "ts": _now_iso()}

                state = _read_state(state_path)
                reviewed = dict(state.get("reviewed_shas") or {})
                reviewed[str(pr_num)] = head_sha
                state["reviewed_shas"] = reviewed
                infra_failures = dict(state.get("infra_failures") or {})
                infra_failures.pop(f"{pr_num}:{head_sha}", None)
                state["infra_failures"] = infra_failures
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status
            except Exception as exc:
                safe_err = _sanitize_error_comment(str(exc), cfg)
                state = _read_state(state_path)
                if auto_heal.is_quota_error(exc):
                    retry_after = time.time() + auto_heal.parse_quota_cooldown_seconds(str(exc))
                    qmap = dict(state.get("quota_retry_after") or {})
                    qmap[str(pr_num)] = retry_after
                    state["quota_retry_after"] = qmap
                    atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                    status = {"project": cfg.project, "state": "quota_deferred", "pr": pr_num, "retry_after": retry_after, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                fail_key = f"{pr_num}:{head_sha}"
                infra_failures = dict(state.get("infra_failures") or {})
                fail_count = int(infra_failures.get(fail_key, 0)) + 1
                infra_failures[fail_key] = fail_count
                state["infra_failures"] = infra_failures
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                if not isinstance(exc, SafetyViolation) and fail_count < MAX_REVIEWER_INFRA_RETRIES:
                    status = {
                        "project": cfg.project,
                        "state": "deferred_retry",
                        "pr": pr_num,
                        "sha": head_sha,
                        "attempt": fail_count,
                        "max_attempts": MAX_REVIEWER_INFRA_RETRIES,
                        "error": safe_err,
                        "ts": _now_iso(),
                    }
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                owner = cfg.allowed_authors[0] if cfg.allowed_authors else ""
                mention = f"@{owner} " if owner else ""
                esc = "" if isinstance(exc, SafetyViolation) else "\n" + auto_heal.render_escalation_marker("infra", dev_infra_sha=auto_heal.current_dev_infra_sha(runner), sha=head_sha, restore_label=REVIEW_NEEDED)
                runner(
                    [
                        gh,
                        "pr",
                        "comment",
                        str(pr_num),
                        "--repo",
                        cfg.repo,
                        "--body",
                        f"{mention}Reviewer failed and escalated to `{AUTO_NEEDS_HUMAN}`: {safe_err}{esc}",
                    ],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                _edit_pr_labels(
                    gh,
                    cfg.repo,
                    pr_num,
                    add=[AUTO_NEEDS_HUMAN],
                    remove=[REVIEW_NEEDED],
                    cwd=cfg.repo_root,
                    strict=False,
                    runner=runner,
                )
                send_ops_notification(
                    f"PR #{pr_num} review failed: {safe_err}",
                    project=cfg.project,
                    source="reviewer",
                    severity="action",
                    url=pr_url,
                    repo=cfg.repo,
                    target_kind="pr",
                    target_number=pr_num,
                    runner=runner,
                )
                status = {
                    "project": cfg.project,
                    "state": "failed",
                    "pr": pr_num,
                    "error": safe_err,
                    "ts": _now_iso(),
                }
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def install_launch_agent(
    repo: Path,
    *,
    devkit_bin: str,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.reviewer"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-reviewer.sh",
        [devkit_bin, "reviewer", "run", "--repo", str(cfg.repo_root)],
    )
    log_dir, _, _, _ = state_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartInterval": cfg.autofix.dispatch_interval_seconds,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": False,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only adversarial PR reviewer worker.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--pr", type=int, default=None)
    p_run.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = state_paths(cfg)
        atomic_private_json(state_path, {"reviewed_shas": {}, "infra_failures": {}}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    from dev_infra import design_reviewer

    result = run_once(repo, pr_override=args.pr, dry_run=args.dry_run, arbiter_fn=design_reviewer.run_arbiter)
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("failed",) else 1
