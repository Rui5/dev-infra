"""Config-driven bounded TDD auto-fix and mini-design worker for GitHub Issues."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Optional, Sequence
from zoneinfo import ZoneInfo

from dev_infra import auto_heal, incidents
from dev_infra.commit_safety import scan_content, scan_repository
from dev_infra.config import ProjectConfig, load_project_config, matches_any_path, resolve_primary_checkout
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
from dev_infra.land_branch import run_verify
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin

AUTO_READY = "auto:ready"
AUTO_DESIGN = "auto:design"
AUTO_IN_PROGRESS = "auto:in-progress"
AUTO_PR_OPENED = "auto:pr-opened"
AUTO_DESIGN_POSTED = "auto:design-posted"
AUTO_NEEDS_HUMAN = "auto:needs-human"
TYPE_FEATURE = "type:feature"
REVIEW_NEEDED = "review:needed"
REVIEW_CHANGES_REQUESTED = "review:changes-requested"
REVIEW_PASSED = "review:passed"
TIER1_SAFE_LABEL = "tier:1-safe"
TIER2_LABEL = "tier:2"
TIER3_LABEL = "tier:3"
AUTO_SCOUT = "auto:scout"
AUTO_SKIP = "auto:skip"
WRITE_PHASES = frozenset({"red", "green", "ci_fix"})
_HEADLESS_WRITE_RULES = (
    "Headless sandbox rules: NEVER set BypassSandbox=true or request unsandboxed commands "
    "(headless print mode auto-denies and aborts the session). "
    "Do NOT run git add, git commit, or git push; leave verified edits in the working tree "
    "so the outer harness runs commit-safety, full verification, commit, and push outside the sandbox. "
    "Run targeted tests with TZ=UTC (and PYTHONPATH=src if src/ exists); if unrelated loopback/socket "
    "tests fail due to sandbox network restrictions, do not bypass the sandbox. "
    "End with a single raw JSON object matching the requested schema."
)
_PREFERRED_JSON_KEYS = frozenset(
    {
        "status",
        "verdict",
        "summary",
        "responses",
        "resolution",
        "findings",
        "checklist_updates",
        "new_regressions",
        "proposals",
        "safety_verdict",
        "reversibility",
        "risk_summary",
        "blocking_security_issues",
        "specific_checks_verified",
        "human_focus_questions",
        "child_slices",
        "test_files",
        "markdown",
    }
)


def _extract_json_object(raw: str) -> Optional[dict[str, Any]]:
    """Extract the final valid JSON object from fenced blocks or free-form model output."""
    if not raw:
        return None
    decoder = json.JSONDecoder()
    candidates: list[dict[str, Any]] = []
    idx = 0
    length = len(raw)
    while idx < length:
        brace = raw.find("{", idx)
        if brace < 0:
            break
        try:
            obj, end = decoder.raw_decode(raw, brace)
        except ValueError:
            idx = brace + 1
            continue
        if isinstance(obj, dict):
            candidates.append(obj)
            idx = end
        else:
            idx = brace + 1
    if not candidates:
        return None
    preferred = [c for c in candidates if _PREFERRED_JSON_KEYS.intersection(c)]
    return preferred[-1] if preferred else candidates[-1]


class SafetyViolation(ValueError):
    """Raised when autofix diff or outgoing content violates guardrails."""


class TransientError(RuntimeError):
    """Raised on retryable network/API/timeout errors."""


def _is_transient_error(exc: Exception) -> bool:
    if auto_heal.is_quota_error(exc):
        return False
    if isinstance(exc, (TransientError, TimeoutError, subprocess.TimeoutExpired)):
        return True
    msg = str(exc).lower()
    return any(tok in msg for tok in ("timeout", "timed out", "502", "503", "504", "connection reset", "temporarily unavailable"))


def _edit_issue_labels(
    gh: str,
    repo_slug: str,
    issue_num: int,
    *,
    add: Sequence[str] = (),
    remove: Sequence[str] = (),
    cwd: Path,
    strict: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> None:
    if not add and not remove:
        return
    cmd = [gh, "issue", "edit", str(issue_num), "--repo", repo_slug]
    for lbl in add:
        cmd.extend(["--add-label", lbl])
    for lbl in remove:
        cmd.extend(["--remove-label", lbl])
    proc = runner(cmd, cwd=cwd, check=False, capture_output=True, text=True)
    if strict and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-300:]
        raise RuntimeError(f"gh edit labels failed (issue #{issue_num}, exit {proc.returncode}): {detail}")


def _edit_pr_labels(
    gh: str,
    repo_slug: str,
    pr_num: int,
    *,
    add: Sequence[str] = (),
    remove: Sequence[str] = (),
    cwd: Path,
    strict: bool = False,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> None:
    if not add and not remove:
        return
    cmd = [gh, "pr", "edit", str(pr_num), "--repo", repo_slug]
    for lbl in add:
        cmd.extend(["--add-label", lbl])
    for lbl in remove:
        cmd.extend(["--remove-label", lbl])
    proc = runner(cmd, cwd=cwd, check=False, capture_output=True, text=True)
    if strict and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()[-300:]
        raise RuntimeError(f"gh edit labels failed (PR #{pr_num}, exit {proc.returncode}): {detail}")


_LOCAL_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]{1,64}(?:/[^\s'\",;:)\]]*)?")


def _sanitize_error_comment(
    text: str,
    cfg: ProjectConfig,
    *,
    max_len: int = 400,
    default: str = "unexpected error",
) -> str:
    msg = _LOCAL_HOME_PATH_RE.sub("<local-path>", (text or "").strip())[:max_len]
    if not msg:
        return default
    if scan_content("<content>", msg.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
        return "error detail omitted by commit-safety scan"
    return msg


def resolve_agy_bin(explicit: Optional[str] = None) -> str:
    """Locate the Antigravity CLI binary, falling back to bare 'agy'."""
    if explicit and explicit != "agy":
        return explicit
    found = shutil.which("agy")
    if found:
        return found
    for candidate in (Path.home() / ".local/bin/agy", Path("/opt/homebrew/bin/agy")):
        if candidate.is_file():
            return str(candidate)
    return "agy"


_REVISE_CMD_RE = re.compile(r"^\s*/revise(?:[ \t]+|\r?\n|$)(.*)$", re.IGNORECASE | re.DOTALL | re.MULTILINE)


def _extract_owner_revise_instructions(comments: Sequence[Any], cfg: ProjectConfig) -> list[str]:
    """Extract /revise instructions authored by allowed owners after the latest review state marker."""
    from dev_infra.reviewer_worker import REVIEW_STATE_START

    comment_list = list(comments or ())
    last_state_idx = -1
    for idx, comment in enumerate(comment_list):
        body = str(comment.get("body") or "") if isinstance(comment, dict) else str(comment)
        if REVIEW_STATE_START in body:
            last_state_idx = idx

    allowed = set(cfg.allowed_authors)
    instructions: list[str] = []
    for comment in comment_list[last_state_idx + 1 :]:
        if not isinstance(comment, dict):
            continue
        author_obj = comment.get("author")
        author = author_obj.get("login") if isinstance(author_obj, dict) else author_obj
        if allowed and author not in allowed:
            continue
        body = str(comment.get("body") or "")
        match = _REVISE_CMD_RE.search(body)
        if not match:
            continue
        text = match.group(1).strip()
        instructions.append(text or "Owner requested revision.")
    return instructions


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _in_quiet_window(start_hhmm: str, end_hhmm: str, tz_name: str, *, now: Optional[datetime] = None) -> bool:
    current = (now or datetime.now(timezone.utc)).astimezone(ZoneInfo(tz_name))
    cur_min = current.hour * 60 + current.minute
    sh, sm = (int(x) for x in start_hhmm.split(":"))
    eh, em = (int(x) for x in end_hhmm.split(":"))
    s_min = sh * 60 + sm
    e_min = eh * 60 + em
    if s_min <= e_min:
        return s_min <= cur_min < e_min
    return cur_min >= s_min or cur_min < e_min


def state_paths(cfg: ProjectConfig) -> tuple[Path, Path, Path, Path]:
    log_dir = cfg.paths.data_root / "logs/autofix"
    return log_dir, log_dir / "state.json", log_dir / "status.json", log_dir / "autofix.lock"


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
        return {"consecutive_failures": 0, "paused": False}
    try:
        data = json.loads(read_private(state_path))
        return data if isinstance(data, dict) else {"consecutive_failures": 0, "paused": False}
    except (OSError, ValueError):
        return {"consecutive_failures": 0, "paused": False}


def hash_files(repo: Path, relpaths: Sequence[str]) -> dict[str, str]:
    """Compute SHA-256 digests for Red-phase test files to enforce immutability during Green."""
    digests: dict[str, str] = {}
    for rel in sorted(set(relpaths)):
        full = repo / rel
        if not full.is_file():
            raise SafetyViolation(f"Frozen test file missing: {rel}")
        digests[rel] = hashlib.sha256(full.read_bytes()).hexdigest()
    return digests


def verify_frozen_hashes(repo: Path, expected: dict[str, str]) -> None:
    """Fail closed if any Phase 1 Red test file was altered or removed during Phase 2 Green."""
    for rel, digest in expected.items():
        full = repo / rel
        if not full.is_file():
            raise SafetyViolation(f"red_test_modified: {rel} was removed")
        actual = hashlib.sha256(full.read_bytes()).hexdigest()
        if actual != digest:
            raise SafetyViolation(f"red_test_modified: {rel} hash changed during green phase")


def select_eligible_issue(
    issues: Sequence[dict[str, Any]],
    cfg: ProjectConfig,
    *,
    design_only: bool = False,
    issue_override: Optional[int] = None,
) -> Optional[tuple[dict[str, Any], str]]:
    """Select one eligible issue authored by an allowed author with auto:ready or auto:design."""
    allowed = set(cfg.allowed_authors)
    candidates: list[tuple[int, dict[str, Any], str]] = []
    for item in issues:
        if str(item.get("state", "")).upper() != "OPEN":
            continue
        num = int(item.get("number", 0))
        if issue_override is not None and num != issue_override:
            continue
        author = (item.get("author") or {}).get("login") if isinstance(item.get("author"), dict) else item.get("author")
        if allowed and author not in allowed:
            continue
        raw_labels = item.get("labels") or []
        labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in raw_labels}
        if labels & {AUTO_IN_PROGRESS, AUTO_PR_OPENED, AUTO_DESIGN_POSTED, AUTO_NEEDS_HUMAN}:
            continue
        is_high_risk = "risk:high" in labels
        if AUTO_DESIGN in labels:
            candidates.append((num, item, "design"))
        elif not design_only and AUTO_READY in labels and not is_high_risk:
            mode = "feature" if TYPE_FEATURE in labels else "fix"
            candidates.append((num, item, mode))
    if not candidates:
        return None
    candidates.sort(key=lambda tup: tup[0])
    _, chosen, mode = candidates[0]
    return chosen, mode


def build_agy_command(
    cfg: ProjectConfig,
    phase: str,
    prompt: str,
    *,
    step_up: bool = False,
    model_override: Optional[str] = None,
    effort_override: Optional[str] = None,
    agy_bin: str = "agy",
    work_dir: Optional[Path] = None,
) -> list[str]:
    """Construct a strictly sandboxed Antigravity CLI invocation for a worker phase."""
    settings = json.dumps(
        {
            "toolPermission": "proceed-in-sandbox",
            "enableTerminalSandbox": True,
            "allowNonWorkspaceAccess": False,
        },
        separators=(",", ":"),
    )
    timeout = cfg.autofix.phase_timeouts_seconds.get(phase, 600)
    cmd = [
        resolve_agy_bin(agy_bin),
        "--sandbox",
        "--settings",
        settings,
        "--disable-slash-commands",
        "--print-timeout",
        f"{timeout}s",
    ]
    if phase in WRITE_PHASES:
        cmd.extend(["--mode", "accept-edits"])
    if cfg.autofix.agy_project:
        cmd.extend(["--project", cfg.autofix.agy_project])

    if phase in ("red", "green", "ci_fix"):
        if step_up and cfg.autofix.coder_step_up_model:
            model = cfg.autofix.coder_step_up_model
            effort = cfg.autofix.coder_step_up_effort or cfg.autofix.coder_effort
        else:
            model = cfg.autofix.coder_model or cfg.autofix.phase_models.get(phase)
            effort = cfg.autofix.coder_effort or cfg.autofix.phase_efforts.get(phase)
    elif phase in ("review", "design_review"):
        model = cfg.autofix.reviewer_model or cfg.autofix.phase_models.get("review")
        effort = cfg.autofix.reviewer_effort or cfg.autofix.phase_efforts.get("review")
    elif phase == "scout":
        model = cfg.autofix.scout_model or cfg.autofix.reviewer_model or cfg.autofix.phase_models.get("review")
        effort = cfg.autofix.scout_effort or cfg.autofix.reviewer_effort or cfg.autofix.phase_efforts.get("review")
    elif phase in ("arbiter", "tier1_safe_audit", "tier1_safe_audit_secondary"):
        model = cfg.autofix.arbiter_model or cfg.autofix.reviewer_model or cfg.autofix.phase_models.get("review")
        effort = cfg.autofix.arbiter_effort or cfg.autofix.reviewer_effort or cfg.autofix.phase_efforts.get("review")
    else:
        model = cfg.autofix.phase_models.get(phase)
        effort = cfg.autofix.phase_efforts.get(phase)

    if model_override:
        model = model_override
    if effort_override:
        effort = effort_override

    if model:
        cmd.extend(["--model", model])
    if effort:
        cmd.extend(["--effort", effort])
    extra_dirs: list[str] = []
    if work_dir is not None:
        wt_resolved = Path(work_dir).resolve()
        extra_dirs.append(str(wt_resolved))
        primary_root = resolve_primary_checkout(wt_resolved)
    else:
        primary_root = resolve_primary_checkout(cfg.repo_root)
    primary_git = (primary_root / ".git").resolve()
    if primary_git.is_dir():
        git_dir_str = str(primary_git)
        if git_dir_str not in extra_dirs:
            extra_dirs.append(git_dir_str)
    for extra_dir in extra_dirs:
        cmd.extend(["--add-dir", extra_dir])
    cmd.append(f"-p={prompt}")
    return cmd


def validate_diff_guardrails(
    repo: Path,
    cfg: ProjectConfig,
    *,
    base_ref: str,
    phase: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Enforce Red test-only scope, Tier-1 protected paths, LOC cap, and commit safety."""
    names_proc = runner(
        ["git", "diff", "--name-only", base_ref],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    untracked_proc = runner(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    changed = sorted(
        {
            line.strip()
            for line in (names_proc.stdout + "\n" + untracked_proc.stdout).splitlines()
            if line.strip()
        }
    )

    if phase == "design" and changed:
        raise SafetyViolation(f"design_modified_repo: {changed}")

    test_prefixes = cfg.autofix.test_path_prefixes
    if phase == "red":
        non_test = [p for p in changed if not matches_any_path(p, test_prefixes)]
        if non_test:
            raise SafetyViolation(f"red_modified_non_test_paths: {non_test}")

    high_risk_hits = [p for p in changed if matches_any_path(p, cfg.high_risk_paths)]
    if high_risk_hits:
        raise SafetyViolation(f"high_risk_path_touched: {high_risk_hits}")

    numstat_proc = runner(
        ["git", "diff", "--numstat", base_ref],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    )
    non_test_loc = 0
    for line in numstat_proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        add_s, del_s, rel = parts[0], parts[1], parts[2]
        if matches_any_path(rel, test_prefixes):
            continue
        if add_s.isdigit():
            non_test_loc += int(add_s)
        if del_s.isdigit():
            non_test_loc += int(del_s)

    if non_test_loc > cfg.autofix.max_non_test_loc:
        raise SafetyViolation(
            f"loc_limit_exceeded: {non_test_loc} > {cfg.autofix.max_non_test_loc}"
        )

    findings = scan_repository(repo, mode="worktree", cfg=cfg)
    if findings:
        raise SafetyViolation(
            "commit_safety_failed: " + "; ".join(f"{f.path} [{f.rule}]" for f in findings[:5])
        )

    return {
        "changed_files": changed,
        "non_test_loc": non_test_loc,
        "behavioral_touched": any(matches_any_path(p, cfg.autofix.behavioral_paths) for p in changed),
    }


def _sanitized_agy_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["DEVKIT_PROCEED"] = "0"
    return env


def _invoke_phase(
    work_dir: Path,
    cfg: ProjectConfig,
    phase: str,
    prompt: str,
    *,
    step_up: bool = False,
    model_override: Optional[str] = None,
    effort_override: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    cmd = build_agy_command(
        cfg,
        phase,
        prompt,
        step_up=step_up,
        model_override=model_override,
        effort_override=effort_override,
        agy_bin=agy_bin,
        work_dir=work_dir,
    )
    timeout = cfg.autofix.phase_timeouts_seconds.get(phase, 600)
    last_exc: Optional[Exception] = None
    attempts = 1 + max(0, int(cfg.autofix.transient_retries))
    for attempt in range(attempts):
        try:
            proc = runner(
                cmd,
                cwd=work_dir,
                check=False,
                capture_output=True,
                text=True,
                env=_sanitized_agy_env(),
                timeout=timeout,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout).strip()[-400:]
                err = ValueError(f"phase_{phase}_failed: exit {proc.returncode}: {detail}")
                if attempt + 1 < attempts and _is_transient_error(err):
                    last_exc = err
                    continue
                raise err
            raw = (proc.stdout or "").strip()
            if not raw:
                err_tail = (proc.stderr or "").strip()[-240:]
                suffix = f": {err_tail}" if err_tail else ""
                raise ValueError(f"empty_agent_output in phase {phase}{suffix}")
            parsed = _extract_json_object(raw)
            if parsed is None:
                err_tail = (proc.stderr or "").strip()[-240:]
                suffix = f": {err_tail}" if err_tail else ""
                raise ValueError(f"invalid_json in phase {phase}{suffix}")
            return parsed
        except subprocess.TimeoutExpired as exc:
            last_exc = TransientError(f"phase_{phase}_timeout: timed out after {timeout}s")
            if attempt + 1 >= attempts:
                raise last_exc from exc
    assert last_exc is not None
    raise last_exc


def _prepare_worker_dir(
    cfg: ProjectConfig,
    issue_num: int,
    mode: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[Path, bool]:
    base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
    if cfg.paths.worker_checkout is not None and (cfg.paths.worker_checkout / ".git").exists():
        worker = cfg.paths.worker_checkout
        runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "checkout", "--detach", base_ref], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "reset", "--hard", base_ref], cwd=worker, check=True, capture_output=True, text=True)
        runner(["git", "clean", "-fdx"], cwd=worker, check=True, capture_output=True, text=True)
        return worker, False

    cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
    wt = cfg.paths.worktree_root / f"autofix-{mode}-{issue_num}"
    if wt.exists():
        runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
    runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
    runner(
        ["git", "worktree", "add", "--detach", str(wt), base_ref],
        cwd=cfg.repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    return wt, True


def _extract_pr_number(url: str) -> int:
    for token in reversed(url.strip().rstrip("/").split("/")):
        if token.isdigit():
            return int(token)
    return 0


def run_once(
    repo: Path,
    *,
    dry_run: bool = False,
    design_only: bool = False,
    issue_override: Optional[int] = None,
    split_review: bool = False,
    design_reviewer_fn: Optional[Callable[..., dict[str, Any]]] = None,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Execute one bounded coder/autofix or mini-design cycle."""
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

    disk = shutil.disk_usage(cfg.paths.data_root)
    if disk.free < cfg.autofix.min_free_gib * (1024 ** 3):
        status = {"project": cfg.project, "state": "deferred", "reason": "low_disk_space", "ts": _now_iso()}
        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
        return status

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            if state.get("paused"):
                status = {"project": cfg.project, "state": "paused", "reason": "circuit_breaker", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            gh = resolve_gh_bin(gh_bin)
            open_prs_proc = runner(
                [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number,headRefName"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            open_auto_prs = [
                p for p in json.loads(open_prs_proc.stdout or "[]")
                if str(p.get("headRefName", "")).startswith(("autofix/", "coder/"))
            ]
            if not design_only and len(open_auto_prs) >= cfg.autofix.max_open_auto_prs:
                status = {"project": cfg.project, "state": "deferred", "reason": "wip_cap_reached", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            issues_proc = runner(
                [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--limit", "100", "--json", "number,title,body,author,labels,state"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            issues = json.loads(issues_proc.stdout or "[]")
            selected = select_eligible_issue(issues, cfg, design_only=design_only, issue_override=issue_override)
            if selected is None:
                status = {"project": cfg.project, "state": "idle", "reason": "no_eligible_issues", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            issue, mode = selected
            issue_num = int(issue["number"])
            issue_title = str(issue.get("title") or "")
            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run",
                    "selected_issue": issue_num,
                    "title": issue_title,
                    "mode": mode,
                }

            issue_key = str(issue_num)
            issue_attempts = dict(state.get("issue_attempts") or {})
            prev_issue_attempts = int(issue_attempts.get(issue_key, 0))
            max_issue_attempts = max(2, 1 + max(0, int(cfg.autofix.max_fix_retries)))

            work_dir, ephemeral = _prepare_worker_dir(cfg, issue_num, mode, runner=runner)
            base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            _edit_issue_labels(
                gh,
                cfg.repo,
                issue_num,
                add=[AUTO_IN_PROGRESS],
                cwd=work_dir,
                runner=runner,
            )
            try:
                if mode == "design":
                    prompt = (
                        f"[Issue #{issue_num} | design] {issue_title}\n\n"
                        f"Produce a read-only 1-page mini-design JSON {{status,title,markdown}} without editing files.\n\n"
                        f"Issue body:\n{issue.get('body', '')}"
                    )
                    design_out = _invoke_phase(
                        work_dir, cfg, "design", prompt, step_up=(prev_issue_attempts > 0), agy_bin=agy_bin, runner=runner
                    )
                    validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="design", runner=runner)
                    md = str(design_out.get("markdown") or "").strip()
                    if not md or scan_content("<content>", md.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        raise SafetyViolation("design_output_unsafe_or_empty")
                    runner(
                        [gh, "issue", "comment", str(issue_num), "--repo", cfg.repo, "--body", md],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    promoted = False
                    created_slices: list[int] = []
                    if cfg.autofix.design_auto_promote and design_reviewer_fn is not None:
                        dr_res = design_reviewer_fn(
                            cfg.repo_root,
                            issue,
                            md,
                            agy_bin=agy_bin,
                            runner=runner,
                        )
                        if dr_res.get("verdict") == "promote":
                            raw_slices = [
                                s for s in (dr_res.get("child_slices") or [])
                                if isinstance(s, dict) and str(s.get("title") or "").strip()
                            ][:5]
                            if raw_slices:
                                existing_titles = {
                                    str(i.get("title") or "").strip().lower()
                                    for i in issues
                                    if isinstance(i, dict) and i.get("title")
                                }
                                for sl in raw_slices:
                                    s_title = str(sl.get("title") or "").strip()
                                    if s_title.lower() in existing_titles:
                                        continue
                                    s_body_raw = str(sl.get("body") or "").strip()
                                    s_body = f"Parent design: #{issue_num}\n\n{s_body_raw}".strip()
                                    if scan_content(
                                        "<content>",
                                        f"{s_title}\n{s_body}".encode("utf-8"),
                                        cfg=cfg,
                                        check_path_allowlist=False,
                                    ):
                                        raise SafetyViolation("child_slice_content_unsafe")
                                    c_proc = runner(
                                        [
                                            gh,
                                            "issue",
                                            "create",
                                            "--repo",
                                            cfg.repo,
                                            "--title",
                                            s_title,
                                            "--body",
                                            s_body,
                                            "--label",
                                            AUTO_READY,
                                            "--label",
                                            TYPE_FEATURE,
                                        ],
                                        cwd=work_dir,
                                        check=True,
                                        capture_output=True,
                                        text=True,
                                    )
                                    c_num = _extract_pr_number(c_proc.stdout or "")
                                    if c_num:
                                        created_slices.append(c_num)
                                    existing_titles.add(s_title.lower())
                                slice_summary = ", ".join(f"#{n}" for n in created_slices) if created_slices else "none (all deduplicated)"
                                runner(
                                    [
                                        gh,
                                        "issue",
                                        "comment",
                                        str(issue_num),
                                        "--repo",
                                        cfg.repo,
                                        "--body",
                                        f"Design auto-promoted into child slices: {slice_summary}.",
                                    ],
                                    cwd=work_dir,
                                    check=True,
                                    capture_output=True,
                                    text=True,
                                )
                                _edit_issue_labels(
                                    gh,
                                    cfg.repo,
                                    issue_num,
                                    add=[AUTO_DESIGN_POSTED],
                                    remove=[AUTO_IN_PROGRESS, AUTO_DESIGN],
                                    cwd=work_dir,
                                    runner=runner,
                                )
                                promoted = True
                            else:
                                _edit_issue_labels(
                                    gh,
                                    cfg.repo,
                                    issue_num,
                                    add=[AUTO_READY],
                                    remove=[AUTO_IN_PROGRESS, AUTO_DESIGN],
                                    cwd=work_dir,
                                    runner=runner,
                                )
                                promoted = True
                        else:
                            reason = _sanitize_error_comment(
                                str(dr_res.get("reason") or "needs_owner_review"),
                                cfg,
                                max_len=200,
                                default="needs_owner_review",
                            )
                            summary = _sanitize_error_comment(
                                str(dr_res.get("summary") or ""),
                                cfg,
                                max_len=400,
                                default="",
                            )
                            note = f"Design review held for owner approval (`{reason}`)"
                            if summary:
                                note = f"{note}: {summary}"
                            runner(
                                [gh, "issue", "comment", str(issue_num), "--repo", cfg.repo, "--body", note],
                                cwd=work_dir,
                                check=False,
                                capture_output=True,
                                text=True,
                            )
                    if not promoted:
                        _edit_issue_labels(
                            gh,
                            cfg.repo,
                            issue_num,
                            add=[AUTO_DESIGN_POSTED],
                            remove=[AUTO_IN_PROGRESS],
                            cwd=work_dir,
                            runner=runner,
                        )
                    if created_slices or (promoted and raw_slices if cfg.autofix.design_auto_promote and design_reviewer_fn is not None and dr_res.get("verdict") == "promote" else False):
                        status = {
                            "project": cfg.project,
                            "state": "design_sliced",
                            "issue": issue_num,
                            "created_slices": created_slices,
                            "ts": _now_iso(),
                        }
                    else:
                        status = {
                            "project": cfg.project,
                            "state": "design_promoted" if promoted else "design_posted",
                            "issue": issue_num,
                            "ts": _now_iso(),
                        }
                    issue_attempts.pop(issue_key, None)
                    state["issue_attempts"] = issue_attempts
                    state["consecutive_failures"] = 0
                else:
                    is_feature = mode == "feature"
                    branch = f"coder/issue-{issue_num}" if is_feature else f"autofix/issue-{issue_num}"
                    title_prefix = "feat" if is_feature else "fix"
                    runner(["git", "checkout", "-B", branch], cwd=work_dir, check=True, capture_output=True, text=True)
                    red_instruction = (
                        f"Edit ONLY test files under {cfg.autofix.test_path_prefixes} to write acceptance tests from the Acceptance Criteria. "
                        if is_feature
                        else f"Edit ONLY test files under {cfg.autofix.test_path_prefixes} to reproduce the bug. "
                    )
                    red_prompt = (
                        f"[Issue #{issue_num} | red] {issue_title}\n\n"
                        f"{red_instruction}"
                        f"Return JSON {{status,test_files,test_targets,failure_summary}}.\n"
                        f"{_HEADLESS_WRITE_RULES}\n\n{issue.get('body', '')}"
                    )
                    red_out = _invoke_phase(
                        work_dir, cfg, "red", red_prompt, step_up=(prev_issue_attempts > 0), agy_bin=agy_bin, runner=runner
                    )
                    red_info = validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="red", runner=runner)
                    if not red_info["changed_files"]:
                        raise SafetyViolation("red_no_tests_written")
                    raw_test_files = red_out.get("test_files") or []
                    if not isinstance(raw_test_files, list):
                        raise SafetyViolation("red_invalid_test_files")
                    work_root = work_dir.resolve()
                    reported_tests: list[str] = []
                    for entry in raw_test_files:
                        rel = str(entry).strip()
                        if not rel:
                            continue
                        if rel.startswith("/") or ".." in Path(rel).parts:
                            raise SafetyViolation(f"red_modified_non_test_paths: [{rel}]")
                        norm = Path(rel).as_posix()
                        if not matches_any_path(norm, cfg.autofix.test_path_prefixes):
                            raise SafetyViolation(f"red_modified_non_test_paths: [{norm}]")
                        if not (work_dir / norm).resolve().is_relative_to(work_root):
                            raise SafetyViolation(f"red_modified_non_test_paths: [{norm}]")
                        reported_tests.append(norm)
                    freeze_targets = sorted(set(red_info["changed_files"]) | set(reported_tests))
                    frozen = hash_files(work_dir, freeze_targets)
                    frozen_bytes = {rel: (work_dir / rel).read_bytes() for rel in frozen}
                    if cfg.verify.tier1 or cfg.verify.tier0:
                        red_ok, _ = run_verify(
                            work_dir, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                        )
                        if red_ok:
                            raise SafetyViolation("red_tests_must_fail_before_green")

                    last_green_err: Optional[Exception] = None
                    green_out: dict[str, Any] = {}
                    green_info: dict[str, Any] = {}
                    verify_msg = ""
                    max_attempts = 1 + max(0, int(cfg.autofix.max_fix_retries))
                    for attempt in range(max_attempts):
                        if attempt > 0:
                            runner(["git", "checkout", "--", "."], cwd=work_dir, check=True, capture_output=True, text=True)
                            runner(["git", "clean", "-fd"], cwd=work_dir, check=True, capture_output=True, text=True)
                            for rel, data in frozen_bytes.items():
                                dest = work_dir / rel
                                dest.parent.mkdir(parents=True, exist_ok=True)
                                dest.write_bytes(data)
                        feedback = f"\n\nPrevious attempt failed: {last_green_err}" if last_green_err else ""
                        green_prompt = (
                            f"[Issue #{issue_num} | green] {issue_title}\n\n"
                            f"{'Implement the feature' if is_feature else 'Fix the bug'} without modifying frozen test files {sorted(frozen)}."
                            f"{feedback}\n"
                            f"Return JSON {{status,summary,changed_files}}.\n{_HEADLESS_WRITE_RULES}"
                        )
                        try:
                            green_out = _invoke_phase(
                                work_dir,
                                cfg,
                                "green",
                                green_prompt,
                                step_up=(attempt > 0 or prev_issue_attempts > 0),
                                agy_bin=agy_bin,
                                runner=runner,
                            )
                            verify_frozen_hashes(work_dir, frozen)
                            green_info = validate_diff_guardrails(work_dir, cfg, base_ref=base_ref, phase="green", runner=runner)
                            ok, verify_msg = run_verify(
                                work_dir, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                            )
                            if not ok:
                                raise ValueError(f"tier1_verify_failed: {verify_msg}")
                            if cfg.verify.smoke:
                                from dev_infra import smoke
                                sm = smoke.run_smoke(work_dir, runner=runner)
                                if not sm.get("ok"):
                                    raise ValueError(f"smoke_failed: {sm.get('detail', '')}")
                            if green_info["behavioral_touched"] and cfg.verify.eval_cmd:
                                ev = runner(list(cfg.verify.eval_cmd), cwd=work_dir, check=False, capture_output=True, text=True)
                                if ev.returncode != 0:
                                    raise ValueError("eval_failed")
                            last_green_err = None
                            break
                        except Exception as exc:
                            last_green_err = exc
                            if attempt + 1 >= max_attempts:
                                raise

                    review_verdict = "pending_external_review"
                    if not split_review:
                        review_prompt = (
                            f"[Issue #{issue_num} | review] {issue_title}\n\n"
                            f"Adversarially review the diff against {base_ref} without editing files. "
                            f"Stay within this worktree and use direct git commands without pipes or redirections; "
                            f"never call read_file on .git or external paths. "
                            f"Return JSON {{verdict,summary,findings}}."
                        )
                        review_out = _invoke_phase(work_dir, cfg, "review", review_prompt, agy_bin=agy_bin, runner=runner)
                        verify_frozen_hashes(work_dir, frozen)
                        if review_out.get("verdict") != "approve":
                            raise ValueError(f"review_rejected: {review_out.get('summary', '')}")
                        review_verdict = str(review_out.get("verdict"))

                    runner(["git", "add", "-A"], cwd=work_dir, check=True, capture_output=True, text=True)
                    runner(
                        ["git", "commit", "-m", f"{title_prefix}(#{issue_num}): {issue_title[:64]}"],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    runner(
                        ["git", "push", "--force-with-lease", "-u", cfg.ops.remote, branch],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    pr_body = (
                        f"Draft {'feature' if is_feature else 'autofix'} for #{issue_num}.\n\n"
                        f"- Summary: {green_out.get('summary', '')}\n"
                        f"- Verification: {verify_msg}\n"
                        f"- Review verdict: {review_verdict}\n"
                    )
                    if scan_content("<content>", pr_body.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        raise SafetyViolation("outgoing_pr_body_unsafe")
                    create_proc = runner(
                        [
                            gh,
                            "pr",
                            "create",
                            "--draft",
                            "--repo",
                            cfg.repo,
                            "--base",
                            cfg.default_branch,
                            "--head",
                            branch,
                            "--title",
                            f"{title_prefix}(#{issue_num}): {issue_title}",
                            "--body",
                            pr_body,
                        ],
                        cwd=work_dir,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    pr_num = _extract_pr_number(create_proc.stdout or "")
                    _edit_issue_labels(
                        gh,
                        cfg.repo,
                        issue_num,
                        add=[AUTO_PR_OPENED],
                        remove=[AUTO_IN_PROGRESS],
                        cwd=work_dir,
                        strict=True,
                        runner=runner,
                    )
                    if split_review and pr_num:
                        pr_add = [REVIEW_NEEDED]
                        if is_feature:
                            pr_add.append(TYPE_FEATURE)
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=pr_add,
                            cwd=work_dir,
                            strict=True,
                            runner=runner,
                        )
                    status = {
                        "project": cfg.project,
                        "state": "pr_opened",
                        "issue": issue_num,
                        "pr": pr_num or None,
                        "branch": branch,
                        "mode": mode,
                        "ts": _now_iso(),
                    }
                    issue_attempts.pop(issue_key, None)
                    state["issue_attempts"] = issue_attempts
                    state["consecutive_failures"] = 0
            except Exception as exc:
                attempt_count = prev_issue_attempts + 1
                if not isinstance(exc, SafetyViolation) and attempt_count < max_issue_attempts:
                    issue_attempts[issue_key] = attempt_count
                    state["issue_attempts"] = issue_attempts
                    _edit_issue_labels(
                        gh,
                        cfg.repo,
                        issue_num,
                        remove=[AUTO_IN_PROGRESS],
                        cwd=work_dir,
                        runner=runner,
                    )
                    status = {
                        "project": cfg.project,
                        "state": "deferred_retry",
                        "issue": issue_num,
                        "attempt": attempt_count,
                        "max_attempts": max_issue_attempts,
                        "error": _sanitize_error_comment(str(exc), cfg),
                        "ts": _now_iso(),
                    }
                    atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                issue_attempts.pop(issue_key, None)
                state["issue_attempts"] = issue_attempts
                _edit_issue_labels(
                    gh,
                    cfg.repo,
                    issue_num,
                    add=[AUTO_NEEDS_HUMAN],
                    remove=[AUTO_IN_PROGRESS],
                    cwd=work_dir,
                    runner=runner,
                )
                state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                if state["consecutive_failures"] >= cfg.autofix.max_consecutive_failures:
                    state["paused"] = True
                status = {
                    "project": cfg.project,
                    "state": "failed",
                    "issue": issue_num,
                    "error": str(exc)[:400],
                    "paused": state["paused"],
                    "ts": _now_iso(),
                }
            finally:
                if ephemeral and work_dir.exists():
                    runner(["git", "worktree", "remove", "--force", str(work_dir)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            auto_handled_design = (
                status["state"] == "design_posted" and bool(cfg.autofix.design_auto_promote)
            )
            send_ops_notification(
                f"autofix {status['state']} (issue #{issue_num})",
                project=cfg.project,
                source="autofix",
                severity=(
                    "action"
                    if status["state"] == "failed"
                    or (status["state"] == "design_posted" and not auto_handled_design)
                    else "info"
                ),
                runner=runner,
            )
            return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def run_pr_revision(
    repo: Path,
    *,
    pr_override: Optional[int] = None,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    arbiter_fn: Optional[Callable[..., dict[str, Any]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Address blocking review comments on an open PR labeled review:changes-requested."""
    from dev_infra.reviewer_worker import parse_review_state, render_review_state

    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            gh = resolve_gh_bin(gh_bin)
            prs_proc = runner(
                [gh, "pr", "list", "--repo", cfg.repo, "--state", "open", "--json", "number,title,headRefName,headRefOid,labels,author,isDraft,url"],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            prs = json.loads(prs_proc.stdout or "[]")
            selected: Optional[dict[str, Any]] = None
            for pr in sorted(prs, key=lambda x: int(x.get("number", 0))):
                num = int(pr.get("number", 0))
                if pr_override is not None and num != pr_override:
                    continue
                labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr.get("labels") or [])}
                if REVIEW_CHANGES_REQUESTED in labels and AUTO_NEEDS_HUMAN not in labels:
                    selected = pr
                    break
            if selected is None:
                status = {"project": cfg.project, "state": "idle", "reason": "no_prs_need_revision", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            pr_num = int(selected["number"])
            pr_url = str(selected.get("url") or f"https://github.com/{cfg.repo}/pull/{pr_num}")
            branch = str(selected.get("headRefName") or "")
            if dry_run:
                return {"project": cfg.project, "state": "dry_run", "pr": pr_num, "branch": branch}

            head_sha = str(selected.get("headRefOid") or "")
            rev_key = f"{pr_num}:{head_sha}"
            rev_attempts = dict(state.get("revision_attempts") or {})
            prev_rev_attempts = int(rev_attempts.get(rev_key, 0))
            max_rev_attempts = max(2, 1 + max(0, int(cfg.autofix.max_fix_retries)))

            wt: Optional[Path] = None
            try:
                view_proc = runner(
                    [gh, "pr", "view", str(pr_num), "--repo", cfg.repo, "--json", "comments"],
                    cwd=cfg.repo_root,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                comments = (json.loads(view_proc.stdout or "{}")).get("comments") or []
                rev_state = parse_review_state(comments)
                revise_instructions = _extract_owner_revise_instructions(comments, cfg)
                open_findings = list(rev_state.get("open_findings") or [])
                round_num = int(rev_state.get("round", 0))
                step_up = (round_num >= 2 and bool(open_findings)) or (prev_rev_attempts > 0)

                cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
                wt = cfg.paths.worktree_root / f"revise-pr-{pr_num}"
                if wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                runner(["git", "fetch", cfg.ops.remote, branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
                runner(["git", "worktree", "add", "--detach", str(wt), f"{cfg.ops.remote}/{branch}"], cwd=cfg.repo_root, check=True, capture_output=True, text=True)

                revise_block = f" Owner /revise instructions: {json.dumps(revise_instructions)}." if revise_instructions else ""
                prompt = (
                    f"[PR #{pr_num} | green | revision round {round_num}]\n"
                    f"Address ONLY the open blocking findings: {json.dumps(open_findings)}.{revise_block} "
                    f"Return JSON {{status,responses:[{{id,resolution:'fixed'|'disputed',detail}}],summary}}.\n"
                    f"{_HEADLESS_WRITE_RULES}"
                )
                out = _invoke_phase(wt, cfg, "green", prompt, step_up=step_up, agy_bin=agy_bin, runner=runner)
                responses = out.get("responses") or []
                disputed = [r for r in responses if isinstance(r, dict) and r.get("resolution") == "disputed"]
                if disputed:
                    arb_res: Optional[dict[str, Any]] = None
                    if arbiter_fn is not None:
                        first = disputed[0]
                        match_f = next((f for f in open_findings if f.get("id") == first.get("id")), {})
                        arb_res = arbiter_fn(
                            cfg.repo_root,
                            pr_number=pr_num,
                            finding=match_f,
                            coder_dispute=str(first.get("detail") or ""),
                            agy_bin=agy_bin,
                            runner=runner,
                        )
                    resolution = str((arb_res or {}).get("resolution") or "").strip().lower()
                    if arb_res and resolution == "reviewer_waive":
                        disputed_ids = {str(r.get("id")) for r in disputed if r.get("id")}
                        remaining_findings = [f for f in open_findings if str(f.get("id")) not in disputed_ids]
                        resolved_hist = list(rev_state.get("resolved_history") or [])
                        for fid in sorted(disputed_ids):
                            if fid not in resolved_hist:
                                resolved_hist.append(fid)
                        rev_state["open_findings"] = remaining_findings
                        rev_state["resolved_history"] = resolved_hist
                        rev_state["last_open_count"] = len(remaining_findings)
                        rev_state["last_reviewed_sha"] = ""
                        rev_state["waived_by_arbiter"] = True
                        waive_note = str(arb_res.get("directive") or "Disputed finding waived by arbiter.")
                        dirty_proc = runner(["git", "status", "--porcelain"], cwd=wt, check=True, capture_output=True, text=True)
                        if dirty_proc.stdout.strip():
                            green_info = validate_diff_guardrails(wt, cfg, base_ref=base_ref, phase="green", runner=runner)
                            ok, verify_msg = run_verify(
                                wt, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                            )
                            if not ok:
                                raise ValueError(f"tier1_verify_failed: {verify_msg}")
                            if cfg.verify.smoke:
                                from dev_infra import smoke
                                sm = smoke.run_smoke(wt, runner=runner)
                                if not sm.get("ok"):
                                    raise ValueError(f"smoke_failed: {sm.get('detail', '')}")
                            if green_info["behavioral_touched"] and cfg.verify.eval_cmd:
                                ev = runner(list(cfg.verify.eval_cmd), cwd=wt, check=False, capture_output=True, text=True)
                                if ev.returncode != 0:
                                    raise ValueError("eval_failed")
                            runner(["git", "add", "-A"], cwd=wt, check=True, capture_output=True, text=True)
                            runner(["git", "commit", "-m", f"chore(pr-{pr_num}): address review round {round_num}"], cwd=wt, check=True, capture_output=True, text=True)
                            runner(["git", "push", "--force-with-lease", cfg.ops.remote, f"HEAD:{branch}"], cwd=wt, check=True, capture_output=True, text=True)
                        runner(
                            [
                                gh,
                                "pr",
                                "comment",
                                str(pr_num),
                                "--repo",
                                cfg.repo,
                                "--body",
                                f"**Arbiter Waiver:** {waive_note}\n\n{render_review_state(rev_state)}",
                            ],
                            cwd=wt,
                            check=True,
                            capture_output=True,
                            text=True,
                        )
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[REVIEW_NEEDED],
                            remove=[REVIEW_CHANGES_REQUESTED],
                            cwd=wt,
                            strict=True,
                            runner=runner,
                        )
                        rev_attempts.pop(rev_key, None)
                        state["revision_attempts"] = rev_attempts
                        state["consecutive_failures"] = 0
                        atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                        status = {"project": cfg.project, "state": "arbiter_waived", "pr": pr_num, "waived": sorted(disputed_ids), "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status
                    if arb_res and resolution == "coder_fix":
                        directive = str(arb_res.get("directive") or "Apply the arbiter directive to resolve the finding.")
                        directive_prompt = (
                            f"[PR #{pr_num} | green | arbiter directive]\n"
                            f"Arbiter directed coder_fix: {directive}\n"
                            f"Open findings: {json.dumps(open_findings)}.{revise_block}\n"
                            f"Return JSON {{status,responses:[{{id,resolution:'fixed',detail}}],summary}}.\n"
                            f"{_HEADLESS_WRITE_RULES}"
                        )
                        out = _invoke_phase(wt, cfg, "green", directive_prompt, step_up=True, agy_bin=agy_bin, runner=runner)
                    else:
                        owner = cfg.allowed_authors[0] if cfg.allowed_authors else ""
                        mention = f"@{owner} " if owner else ""
                        question = str((arb_res or {}).get("owner_question") or f"Disputed findings on PR #{pr_num}: {json.dumps(disputed)}")
                        runner(
                            [gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", f"{mention}{question}"],
                            cwd=wt,
                            check=True,
                            capture_output=True,
                            text=True,
                        )
                        _edit_pr_labels(
                            gh,
                            cfg.repo,
                            pr_num,
                            add=[AUTO_NEEDS_HUMAN],
                            remove=[REVIEW_CHANGES_REQUESTED],
                            cwd=wt,
                            strict=True,
                            runner=runner,
                        )
                        send_ops_notification(
                            f"PR #{pr_num} disputed finding requires owner decision.",
                            project=cfg.project,
                            source="coder",
                            severity="action",
                            url=pr_url,
                            repo=cfg.repo,
                            target_kind="pr",
                            target_number=pr_num,
                            runner=runner,
                        )
                        rev_attempts.pop(rev_key, None)
                        state["revision_attempts"] = rev_attempts
                        atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                        status = {"project": cfg.project, "state": "needs_human", "pr": pr_num, "disputed": disputed, "ts": _now_iso()}
                        atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                        return status

                green_info = validate_diff_guardrails(wt, cfg, base_ref=base_ref, phase="green", runner=runner)
                ok, verify_msg = run_verify(
                    wt, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                )
                if not ok:
                    raise ValueError(f"tier1_verify_failed: {verify_msg}")
                if cfg.verify.smoke:
                    from dev_infra import smoke
                    sm = smoke.run_smoke(wt, runner=runner)
                    if not sm.get("ok"):
                        raise ValueError(f"smoke_failed: {sm.get('detail', '')}")
                if green_info["behavioral_touched"] and cfg.verify.eval_cmd:
                    ev = runner(list(cfg.verify.eval_cmd), cwd=wt, check=False, capture_output=True, text=True)
                    if ev.returncode != 0:
                        raise ValueError("eval_failed")
                dirty_proc = runner(["git", "status", "--porcelain"], cwd=wt, check=True, capture_output=True, text=True)
                if not dirty_proc.stdout.strip():
                    raise ValueError("revision_no_changes")
                runner(["git", "add", "-A"], cwd=wt, check=True, capture_output=True, text=True)
                runner(["git", "commit", "-m", f"chore(pr-{pr_num}): address review round {round_num}"], cwd=wt, check=True, capture_output=True, text=True)
                runner(["git", "push", "--force-with-lease", cfg.ops.remote, f"HEAD:{branch}"], cwd=wt, check=True, capture_output=True, text=True)
                summary_text = str(out.get("summary") or "Addressed blocking findings.")
                comment_body = f"Revision pushed (round {round_num}): {summary_text}"
                if revise_instructions and not open_findings:
                    safe_revise_ctx = _sanitize_error_comment(
                        "\n---\n".join(revise_instructions),
                        cfg,
                        max_len=1500,
                        default="Owner requested revision.",
                    )
                    reset_state = {
                        "round": 0,
                        "last_reviewed_sha": "",
                        "open_findings": [],
                        "resolved_history": list(rev_state.get("resolved_history") or []),
                        "reopened_counts": dict(rev_state.get("reopened_counts") or {}),
                        "stall_rounds": 0,
                        "last_open_count": 0,
                        "owner_revise_context": safe_revise_ctx,
                    }
                    comment_body = f"{comment_body}\n\n{render_review_state(reset_state)}"
                runner([gh, "pr", "comment", str(pr_num), "--repo", cfg.repo, "--body", comment_body], cwd=wt, check=True, capture_output=True, text=True)
                _edit_pr_labels(
                    gh,
                    cfg.repo,
                    pr_num,
                    add=[REVIEW_NEEDED],
                    remove=[REVIEW_CHANGES_REQUESTED],
                    cwd=wt,
                    strict=True,
                    runner=runner,
                )
                rev_attempts.pop(rev_key, None)
                state["revision_attempts"] = rev_attempts
                state["consecutive_failures"] = 0
                status = {"project": cfg.project, "state": "revision_pushed", "pr": pr_num, "step_up": step_up, "ts": _now_iso()}
            except Exception as exc:
                safe_err = _sanitize_error_comment(str(exc), cfg)
                if auto_heal.is_quota_error(exc):
                    retry_after = time.time() + auto_heal.parse_quota_cooldown_seconds(str(exc))
                    qmap = dict(state.get("quota_retry_after") or {})
                    qmap[str(pr_num)] = retry_after
                    state["quota_retry_after"] = qmap
                    atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                    status = {"project": cfg.project, "state": "quota_deferred", "pr": pr_num, "retry_after": retry_after, "ts": _now_iso()}
                    atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                    return status
                attempt_count = prev_rev_attempts + 1
                if not isinstance(exc, SafetyViolation) and attempt_count < max_rev_attempts:
                    rev_attempts[rev_key] = attempt_count
                    state["revision_attempts"] = rev_attempts
                    status = {
                        "project": cfg.project,
                        "state": "deferred_retry",
                        "pr": pr_num,
                        "sha": head_sha,
                        "attempt": attempt_count,
                        "max_attempts": max_rev_attempts,
                        "error": safe_err,
                        "ts": _now_iso(),
                    }
                else:
                    rev_attempts.pop(rev_key, None)
                    state["revision_attempts"] = rev_attempts
                    owner = cfg.allowed_authors[0] if cfg.allowed_authors else ""
                    mention = f"@{owner} " if owner else ""
                    esc = (
                        ""
                        if isinstance(exc, SafetyViolation)
                        else "\n" + auto_heal.render_escalation_marker("infra", dev_infra_sha=auto_heal.current_dev_infra_sha(runner), sha=head_sha, restore_label=REVIEW_CHANGES_REQUESTED)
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
                            f"{mention}Revision failed and escalated to `{AUTO_NEEDS_HUMAN}`: {safe_err}{esc}",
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
                        remove=[REVIEW_CHANGES_REQUESTED],
                        cwd=cfg.repo_root,
                        strict=False,
                        runner=runner,
                    )
                    state["consecutive_failures"] = int(state.get("consecutive_failures", 0)) + 1
                    if state["consecutive_failures"] >= cfg.autofix.max_consecutive_failures:
                        state["paused"] = True
                    status = {
                        "project": cfg.project,
                        "state": "failed",
                        "pr": pr_num,
                        "error": safe_err,
                        "paused": bool(state.get("paused")),
                        "ts": _now_iso(),
                    }
                    send_ops_notification(
                        f"PR #{pr_num} revision failed: {safe_err}",
                        project=cfg.project,
                        source="coder",
                        severity="action",
                        url=pr_url,
                        repo=cfg.repo,
                        target_kind="pr",
                        target_number=pr_num,
                        runner=runner,
                    )
            finally:
                if wt is not None and wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

            atomic_private_json(state_path, state, repo_root=cfg.repo_root)
            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def triage_untriaged_issues(
    repo: Path,
    issues: Sequence[dict[str, Any]],
    cfg: ProjectConfig,
    *,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    decisions_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[dict[str, Any]]:
    """Auto-label untriaged open owner-authored issues into auto:ready or auto:design."""
    if not cfg.autofix.auto_triage_issues or not cfg.repo:
        return []
    skip_labels = {
        AUTO_READY,
        AUTO_DESIGN,
        AUTO_IN_PROGRESS,
        AUTO_PR_OPENED,
        AUTO_DESIGN_POSTED,
        AUTO_NEEDS_HUMAN,
        AUTO_SKIP,
        "wontfix",
        "duplicate",
        "manual",
    }
    allowed = set(cfg.allowed_authors)
    allowed_extra = {"risk:high", "risk:low", TYPE_FEATURE}
    use_decisions = decisions_fn is not None or (cfg.decisions.enabled and cfg.decisions.enable_triage)
    eval_fn: Optional[Callable[..., Optional[dict[str, Any]]]] = None
    prd_text = ""
    if use_decisions:
        from dev_infra import decisions

        eval_fn = decisions_fn or decisions.evaluate_issue_triage
        prd_path = Path(repo) / "docs/PRD.md"
        if prd_path.is_file():
            try:
                prd_text = prd_path.read_text(encoding="utf-8", errors="replace")[:4000]
            except OSError:
                prd_text = ""

    gh = resolve_gh_bin(gh_bin) if not dry_run else ""
    triaged: list[dict[str, Any]] = []

    for item in issues:
        if str(item.get("state", "")).upper() != "OPEN":
            continue
        author = (item.get("author") or {}).get("login") if isinstance(item.get("author"), dict) else item.get("author")
        if allowed and author not in allowed:
            continue
        raw_labels = list(item.get("labels") or [])
        labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in raw_labels}
        if labels & skip_labels:
            continue
        body_low = str(item.get("body") or "").lower()
        if "risk:high" in labels:
            target = AUTO_DESIGN
        elif TYPE_FEATURE in labels and "risk:low" not in labels and "acceptance criteria" not in body_low:
            target = AUTO_DESIGN
        else:
            target = AUTO_READY

        extra_add: list[str] = []
        if eval_fn is not None:
            dec = eval_fn(cfg, item, prd_text=prd_text)
            if isinstance(dec, dict):
                dec_target = str(dec.get("target_label") or "").strip()
                if dec_target in (AUTO_READY, AUTO_DESIGN):
                    target = AUTO_DESIGN if "risk:high" in labels else dec_target
                for lbl in (dec.get("extra_labels") or []):
                    if isinstance(lbl, str) and lbl in allowed_extra and lbl not in labels and lbl not in extra_add:
                        extra_add.append(lbl)
                if "risk:high" in extra_add:
                    target = AUTO_DESIGN

        to_add = [target, *extra_add]
        issue_num = int(item.get("number", 0))
        if not dry_run:
            _edit_issue_labels(gh, cfg.repo, issue_num, add=to_add, cwd=cfg.repo_root, runner=runner)
        for lbl in to_add:
            raw_labels.append({"name": lbl})
        if isinstance(item, dict):
            item["labels"] = raw_labels
        triaged.append({"issue": issue_num, "label": target, "extra_labels": extra_add, "dry_run": dry_run})
    return triaged


def _try_rebase_resolves_ci(
    wt: Path,
    cfg: ProjectConfig,
    base_ref: str,
    pre_heal_sha: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> bool:
    """Return True if rebasing onto base_ref resolves a locally reproduced UTC CI failure."""
    behind_proc = runner(
        ["git", "rev-list", "--count", f"HEAD..{base_ref}"],
        cwd=wt, check=False, capture_output=True, text=True,
    )
    behind_raw = (behind_proc.stdout or "").strip() if behind_proc.returncode == 0 else "0"
    if not (behind_raw.isdigit() and int(behind_raw) > 0):
        return False
    env = auto_heal.hermetic_ci_env()
    pre_ok, _ = run_verify(wt, cfg, tier="1", env=env, runner=runner)
    if pre_ok and cfg.verify.smoke:
        from dev_infra import smoke

        pre_ok = bool(smoke.run_smoke(wt, command_only=True, runner=runner).get("ok"))
    if pre_ok:
        return False
    reb = runner(["git", "rebase", base_ref], cwd=wt, check=False, capture_output=True, text=True)
    if reb.returncode != 0:
        runner(["git", "rebase", "--abort"], cwd=wt, check=False, capture_output=True, text=True)
        return False
    post_ok, _ = run_verify(wt, cfg, tier="1", env=env, runner=runner)
    if post_ok and cfg.verify.smoke:
        from dev_infra import smoke

        post_ok = bool(smoke.run_smoke(wt, command_only=True, runner=runner).get("ok"))
    if post_ok:
        return True
    runner(["git", "reset", "--hard", pre_heal_sha], cwd=wt, check=True, capture_output=True, text=True)
    return False


def run_pr_self_heal(
    repo: Path,
    *,
    pr_number: int,
    mode: str,
    ci_summary: str = "",
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Self-heal a PR with merge conflicts ('rebase') or failing CI ('ci_fix')."""
    from dev_infra import tier1_safety

    if mode not in ("rebase", "ci_fix"):
        raise ValueError(f"Unsupported self-heal mode: {mode}")
    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            heal_attempts = dict(state.get("pr_heal_attempts") or {})
            attempts = int(heal_attempts.get(str(pr_number), 0))

            gh = resolve_gh_bin(gh_bin)
            view_proc = runner(
                [
                    gh,
                    "pr",
                    "view",
                    str(pr_number),
                    "--repo",
                    cfg.repo,
                    "--json",
                    "number,title,headRefName,headRefOid,labels,author,url,comments,files",
                ],
                cwd=cfg.repo_root,
                check=True,
                capture_output=True,
                text=True,
            )
            pr = json.loads(view_proc.stdout or "{}")
            labels = {lbl["name"] if isinstance(lbl, dict) else str(lbl) for lbl in (pr.get("labels") or [])}
            branch = str(pr.get("headRefName") or "")
            author = (pr.get("author") or {}).get("login") if isinstance(pr.get("author"), dict) else pr.get("author")
            pr_url = str(pr.get("url") or f"https://github.com/{cfg.repo}/pull/{pr_number}")
            allowed = set(cfg.allowed_authors)

            if AUTO_NEEDS_HUMAN in labels:
                return {"project": cfg.project, "state": "skipped_needs_human", "pr": pr_number, "ts": _now_iso()}
            if allowed and author not in allowed and not branch.startswith(("autofix/", "coder/")):
                return {"project": cfg.project, "state": "skipped_unauthorized", "pr": pr_number, "ts": _now_iso()}

            if dry_run:
                return {"project": cfg.project, "state": "dry_run", "pr": pr_number, "mode": mode, "attempts": attempts}

            if attempts >= int(cfg.autofix.max_ci_heal_attempts):
                msg = f"Self-heal budget exhausted ({attempts}/{cfg.autofix.max_ci_heal_attempts}) for mode `{mode}` on PR #{pr_number}."
                if mode == "ci_fix":
                    runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                    bsha = runner(["git", "rev-parse", f"{cfg.ops.remote}/{cfg.default_branch}"], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                    base_sha = (bsha.stdout or "").strip() if bsha.returncode == 0 else ""
                    if base_sha:
                        msg = f"{msg}\n{auto_heal.render_escalation_marker('stale_ci', base_sha=base_sha, sha=str(pr.get('headRefOid') or ''), restore_label=REVIEW_NEEDED)}"
                runner(
                    [gh, "pr", "comment", str(pr_number), "--repo", cfg.repo, "--body", msg],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                _edit_pr_labels(
                    gh,
                    cfg.repo,
                    pr_number,
                    add=[AUTO_NEEDS_HUMAN],
                    remove=[REVIEW_NEEDED, REVIEW_PASSED, TIER2_LABEL, TIER3_LABEL, TIER1_SAFE_LABEL],
                    cwd=cfg.repo_root,
                    runner=runner,
                )
                send_ops_notification(
                    msg,
                    project=cfg.project,
                    source="coder",
                    severity="action",
                    url=pr_url,
                    repo=cfg.repo,
                    target_kind="pr",
                    target_number=pr_number,
                    runner=runner,
                )
                status = {"project": cfg.project, "state": "needs_human", "pr": pr_number, "mode": mode, "reason": "heal_budget_exhausted", "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            heal_attempts[str(pr_number)] = attempts + 1
            state["pr_heal_attempts"] = heal_attempts
            atomic_private_json(state_path, state, repo_root=cfg.repo_root)

            cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
            wt = cfg.paths.worktree_root / f"heal-pr-{pr_number}"
            if wt.exists():
                runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            runner(["git", "fetch", cfg.ops.remote, branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
            runner(["git", "worktree", "add", "--detach", str(wt), f"{cfg.ops.remote}/{branch}"], cwd=cfg.repo_root, check=True, capture_output=True, text=True)

            is_sensitive = lambda p: tier1_safety.is_sensitive_code_path(p, cfg.autofix.test_path_prefixes)
            try:
                pre_heal_sha = runner(
                    ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
                ).stdout.strip()
                clean_rebase = False
                rebase_resolved_ci = False
                reship_mode = mode
                delta_files: list[str] = []

                if mode == "rebase":
                    reb = runner(["git", "rebase", base_ref], cwd=wt, check=False, capture_output=True, text=True)
                    if reb.returncode != 0:
                        runner(["git", "rebase", "--abort"], cwd=wt, check=False, capture_output=True, text=True)
                        conflicted_files = auto_heal.prepare_conflict_merge(wt, base_ref, runner=runner)
                        if not conflicted_files:
                            runner(["git", "merge", "--abort"], cwd=wt, check=False, capture_output=True, text=True)
                            raise ValueError("merge_conflict_files_not_detected")
                        protected_conflicts = [
                            p
                            for p in conflicted_files
                            if matches_any_path(p, cfg.high_risk_paths)
                            or matches_any_path(p, cfg.never_auto_ship_paths)
                            or is_sensitive(p)
                        ]
                        if protected_conflicts:
                            runner(["git", "merge", "--abort"], cwd=wt, check=False, capture_output=True, text=True)
                            msg = (
                                f"Merge conflict on PR #{pr_number} touches protected file(s) "
                                f"`{', '.join(protected_conflicts)}`; escalating to `{AUTO_NEEDS_HUMAN}`."
                            )
                            runner(
                                [gh, "pr", "comment", str(pr_number), "--repo", cfg.repo, "--body", msg],
                                cwd=cfg.repo_root,
                                check=False,
                                capture_output=True,
                                text=True,
                            )
                            _edit_pr_labels(
                                gh,
                                cfg.repo,
                                pr_number,
                                add=[AUTO_NEEDS_HUMAN],
                                remove=[REVIEW_NEEDED, REVIEW_PASSED, TIER2_LABEL, TIER3_LABEL, TIER1_SAFE_LABEL],
                                cwd=cfg.repo_root,
                                runner=runner,
                            )
                            send_ops_notification(
                                msg,
                                project=cfg.project,
                                source="coder",
                                severity="action",
                                url=pr_url,
                                repo=cfg.repo,
                                target_kind="pr",
                                target_number=pr_number,
                                runner=runner,
                            )
                            status = {
                                "project": cfg.project,
                                "state": "needs_human",
                                "pr": pr_number,
                                "mode": mode,
                                "attempt": attempts + 1,
                                "reason": "protected_conflict_path",
                                "conflicted_files": protected_conflicts,
                                "ts": _now_iso(),
                            }
                            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                            return status

                        prompt = (
                            f"[PR #{pr_number} | ci_fix | conflict_merge]\n"
                            f"A no-commit merge of {base_ref} left conflict markers in ONLY these files: "
                            f"{json.dumps(conflicted_files)}.\n"
                            f"Edit ONLY those files to resolve every conflict marker cleanly and pass tests. "
                            f"Do NOT run any git commands. Return JSON {{status,summary}}.\n{_HEADLESS_WRITE_RULES}"
                        )
                        out = _invoke_phase(wt, cfg, "ci_fix", prompt, step_up=True, agy_bin=agy_bin, runner=runner)
                        post_agy_head = runner(
                            ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
                        ).stdout.strip()
                        if post_agy_head != pre_heal_sha:
                            raise SafetyViolation("conflict_merge_agent_moved_head")

                        remaining = auto_heal.find_conflict_markers(wt, conflicted_files)
                        if remaining:
                            raise ValueError(f"conflict_markers_remain: {remaining}")

                        wt_unstaged = runner(
                            ["git", "diff", "--name-only"], cwd=wt, check=True, capture_output=True, text=True
                        ).stdout
                        wt_untracked = runner(
                            ["git", "ls-files", "--others", "--exclude-standard"],
                            cwd=wt,
                            check=True,
                            capture_output=True,
                            text=True,
                        ).stdout
                        wt_modified = sorted(
                            {
                                line.strip()
                                for line in (wt_unstaged + "\n" + wt_untracked).splitlines()
                                if line.strip()
                            }
                        )
                        delta_files = sorted(set(conflicted_files) | set(wt_modified))
                        protected_delta = [
                            p
                            for p in delta_files
                            if matches_any_path(p, cfg.high_risk_paths)
                            or matches_any_path(p, cfg.never_auto_ship_paths)
                            or is_sensitive(p)
                        ]
                        if protected_delta:
                            raise SafetyViolation(f"protected_path_touched: {protected_delta}")
                        findings = scan_repository(wt, mode="worktree", cfg=cfg)
                        if findings:
                            raise SafetyViolation(
                                "commit_safety_failed: "
                                + "; ".join(f"{f.path} [{f.rule}]" for f in findings[:5])
                            )

                        runner(["git", "add", "-A"], cwd=wt, check=True, capture_output=True, text=True)
                        runner(
                            ["git", "commit", "-m", f"chore(pr-{pr_number}): resolve merge conflicts with {base_ref}"],
                            cwd=wt,
                            check=True,
                            capture_output=True,
                            text=True,
                        )
                        anc = runner(
                            ["git", "merge-base", "--is-ancestor", base_ref, "HEAD"],
                            cwd=wt,
                            check=False,
                            capture_output=True,
                            text=True,
                        )
                        if anc.returncode != 0:
                            raise ValueError(f"merge_missing_base_ancestor: {base_ref}")
                        clean_rebase = False
                        comment_text = f"Auto-heal (merge conflict resolved): {out.get('summary', 'resolved')}"
                    else:
                        clean_rebase = True
                        comment_text = f"Auto-heal: cleanly rebased onto `{base_ref}`."
                elif _try_rebase_resolves_ci(wt, cfg, base_ref, pre_heal_sha, runner=runner):
                    rebase_resolved_ci = True
                    clean_rebase = True
                    reship_mode = "rebase"
                    comment_text = (
                        f"Auto-heal: cleanly rebased onto `{base_ref}`, resolving failing CI "
                        "(reproduced pre-rebase and verified green post-rebase under TZ=UTC)."
                    )
                else:
                    safe_summary = ci_summary.strip()[:3500]
                    if scan_content("<content>", safe_summary.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                        safe_summary = "CI failure detail omitted by commit-safety scan."
                    prompt = (
                        f"[PR #{pr_number} | ci_fix]\n"
                        f"Fix the failing CI check without modifying high-risk paths or weakening tests.\n"
                        f"Failure summary:\n{safe_summary}\n\n"
                        f"Return JSON {{status,summary}}.\n{_HEADLESS_WRITE_RULES}"
                    )
                    out = _invoke_phase(wt, cfg, "ci_fix", prompt, step_up=(attempts > 0), agy_bin=agy_bin, runner=runner)
                    dirty_chk = runner(["git", "status", "--porcelain"], cwd=wt, check=True, capture_output=True, text=True)
                    if dirty_chk.stdout.strip():
                        runner(["git", "add", "-A"], cwd=wt, check=True, capture_output=True, text=True)
                        runner(["git", "commit", "-m", f"fix(pr-{pr_number}): repair failing CI"], cwd=wt, check=True, capture_output=True, text=True)
                    post_fix_sha = runner(
                        ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
                    ).stdout.strip()
                    if post_fix_sha == pre_heal_sha:
                        raise ValueError("ci_fix_no_changes_committed")

                    validate_diff_guardrails(wt, cfg, base_ref=pre_heal_sha, phase="green", runner=runner)
                    delta_proc = runner(
                        ["git", "diff", "--name-only", f"{pre_heal_sha}..HEAD"],
                        cwd=wt,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                    delta_files = sorted(
                        {line.strip() for line in (delta_proc.stdout or "").splitlines() if line.strip()}
                    )
                    protected_delta = [
                        p
                        for p in delta_files
                        if matches_any_path(p, cfg.never_auto_ship_paths) or is_sensitive(p)
                    ]
                    if protected_delta:
                        raise SafetyViolation(f"never_auto_ship_path_touched: {protected_delta}")
                    comment_text = f"Auto-heal (CI fix attempt {attempts + 1}): {out.get('summary', 'applied fix')}"

                if not rebase_resolved_ci:
                    ok, verify_msg = run_verify(
                        wt, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                    )
                    if not ok:
                        raise ValueError(f"tier1_verify_failed: {verify_msg}")
                    if cfg.verify.smoke:
                        from dev_infra import smoke
                        sm = smoke.run_smoke(wt, runner=runner)
                        if not sm.get("ok"):
                            raise ValueError(f"smoke_failed: {sm.get('detail', '')}")

                can_reship, reship_reason = auto_heal.should_reship_after_heal(
                    pr.get("comments") or [],
                    labels,
                    cfg,
                    mode=reship_mode,
                    delta_files=delta_files,
                    clean_rebase=clean_rebase,
                    pr_files=[str(f.get("path") or "") for f in (pr.get("files") or []) if isinstance(f, dict)],
                    never_auto_ship_paths=cfg.never_auto_ship_paths,
                    is_sensitive_fn=is_sensitive,
                )
                if can_reship:
                    comment_text = f"{comment_text} Auto-reship queued (`{reship_reason}`)."
                runner(["git", "push", "--force-with-lease", cfg.ops.remote, f"HEAD:{branch}"], cwd=wt, check=True, capture_output=True, text=True)
                runner([gh, "pr", "comment", str(pr_number), "--repo", cfg.repo, "--body", comment_text], cwd=wt, check=False, capture_output=True, text=True)

                if can_reship:
                    runner(
                        [
                            gh,
                            "pr",
                            "comment",
                            str(pr_number),
                            "--repo",
                            cfg.repo,
                            "--body",
                            "/ship",
                        ],
                        cwd=wt,
                        check=False,
                        capture_output=True,
                        text=True,
                    )
                else:
                    _edit_pr_labels(
                        gh,
                        cfg.repo,
                        pr_number,
                        add=[REVIEW_NEEDED],
                        remove=[REVIEW_PASSED, TIER1_SAFE_LABEL, TIER2_LABEL, TIER3_LABEL, REVIEW_CHANGES_REQUESTED],
                        cwd=wt,
                        runner=runner,
                    )
                status = {
                    "project": cfg.project,
                    "state": "healed",
                    "pr": pr_number,
                    "mode": mode,
                    "attempt": attempts + 1,
                    "clean_rebase": clean_rebase,
                    "rebase_resolved_ci": rebase_resolved_ci,
                    "reshipped": can_reship,
                    "reship_reason": reship_reason,
                    "ts": _now_iso(),
                }
            except Exception as exc:
                if auto_heal.is_quota_error(exc):
                    retry_after = time.time() + auto_heal.parse_quota_cooldown_seconds(str(exc))
                    heal_attempts[str(pr_number)] = attempts
                    state["pr_heal_attempts"] = heal_attempts
                    qmap = dict(state.get("quota_retry_after") or {})
                    qmap[str(pr_number)] = retry_after
                    state["quota_retry_after"] = qmap
                    atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                    status = {"project": cfg.project, "state": "quota_deferred", "pr": pr_number, "mode": mode, "retry_after": retry_after, "ts": _now_iso()}
                else:
                    status = {"project": cfg.project, "state": "heal_failed", "pr": pr_number, "mode": mode, "attempt": attempts + 1, "error": str(exc)[:400], "ts": _now_iso()}
            finally:
                if wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)

            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def try_recover_stale_ci_pr(
    repo: Path,
    *,
    pr_number: int,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Deterministically rebase and recover a non-sensitive stale_ci escalated PR if UTC CI turns green."""
    from dev_infra import tier1_safety

    cfg = load_project_config(repo)
    if not cfg.repo:
        return {"project": cfg.project, "state": "not_recovered", "reason": "no_repo"}
    _, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(state_path.parent, repo_root=cfg.repo_root)
    is_sensitive = lambda p: tier1_safety.is_sensitive_code_path(p, cfg.autofix.test_path_prefixes)
    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            gh = resolve_gh_bin(gh_bin)
            wt: Optional[Path] = None
            try:
                view = runner([gh, "pr", "view", str(pr_number), "--repo", cfg.repo, "--json", "headRefName,labels,comments,files"], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
                pr = json.loads(view.stdout or "{}")
                if not isinstance(pr, dict):
                    raise ValueError("invalid pr payload")
                labels = {l["name"] if isinstance(l, dict) else str(l) for l in (pr.get("labels") or [])}
                pr_files = [str(f.get("path") or "") for f in (pr.get("files") or []) if isinstance(f, dict)]
                branch = str(pr.get("headRefName") or "")
                if "risk:high" in labels or not branch or any(matches_any_path(p, cfg.never_auto_ship_paths) or is_sensitive(p) for p in pr_files):
                    return {"project": cfg.project, "state": "not_recovered", "reason": "protected_pr", "pr": pr_number}
                base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
                runner(["git", "fetch", cfg.ops.remote, cfg.default_branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                runner(["git", "fetch", cfg.ops.remote, branch], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
                wt = cfg.paths.worktree_root / f"recover-pr-{pr_number}"
                if wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
                runner(["git", "worktree", "add", "--detach", str(wt), f"{cfg.ops.remote}/{branch}"], cwd=cfg.repo_root, check=True, capture_output=True, text=True)
                pre_sha = runner(["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True).stdout.strip()
                if not _try_rebase_resolves_ci(wt, cfg, base_ref, pre_sha, runner=runner):
                    return {"project": cfg.project, "state": "not_recovered", "reason": "rebase_did_not_fix_ci", "pr": pr_number}
                can_reship, _ = auto_heal.should_reship_after_heal(pr.get("comments") or [], labels - {AUTO_NEEDS_HUMAN}, cfg, mode="rebase", delta_files=[], clean_rebase=True, pr_files=pr_files, never_auto_ship_paths=cfg.never_auto_ship_paths, is_sensitive_fn=is_sensitive)
                runner(["git", "push", "--force-with-lease", cfg.ops.remote, f"HEAD:{branch}"], cwd=wt, check=True, capture_output=True, text=True)
                _edit_pr_labels(gh, cfg.repo, pr_number, add=[] if can_reship else [REVIEW_NEEDED], remove=[AUTO_NEEDS_HUMAN, REVIEW_PASSED, TIER1_SAFE_LABEL, TIER2_LABEL, TIER3_LABEL, REVIEW_CHANGES_REQUESTED], cwd=wt, runner=runner)
                runner([gh, "pr", "comment", str(pr_number), "--repo", cfg.repo, "--body", f"Auto-recovered after `{base_ref}` advanced: clean rebase verified green under `TZ=UTC`."], cwd=wt, check=False, capture_output=True, text=True)
                if can_reship:
                    runner([gh, "pr", "comment", str(pr_number), "--repo", cfg.repo, "--body", "/ship"], cwd=wt, check=False, capture_output=True, text=True)
                state = _read_state(state_path)
                ha = dict(state.get("pr_heal_attempts") or {})
                ha.pop(str(pr_number), None)
                state["pr_heal_attempts"] = ha
                atomic_private_json(state_path, state, repo_root=cfg.repo_root)
                status = {"project": cfg.project, "state": "recovered", "pr": pr_number, "reshipped": can_reship, "ts": _now_iso()}
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status
            except (subprocess.SubprocessError, OSError, ValueError) as exc:
                return {
                    "project": cfg.project,
                    "state": "not_recovered",
                    "reason": "recovery_error",
                    "error": _sanitize_error_comment(str(exc), cfg),
                    "pr": pr_number,
                    "ts": _now_iso(),
                }
            finally:
                if wt is not None and wt.exists():
                    runner(["git", "worktree", "remove", "--force", str(wt)], cwd=cfg.repo_root, check=False, capture_output=True, text=True)
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "pr": pr_number}


def run_main_ci_self_heal(
    repo: Path,
    *,
    run_id: str,
    workflow_name: str,
    failing_sha: str,
    ci_summary: str = "",
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    agy_bin: str = "agy",
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Open a repair PR for failing default-branch CI, or file a deduplicated incident on failure."""
    from dev_infra import tier1_safety

    cfg = load_project_config(repo)
    if not cfg.repo:
        raise ValueError("Missing 'repo' slug in .dev-infra.json")
    log_dir, state_path, status_path, lock_path = state_paths(cfg)
    private_directory(log_dir, repo_root=cfg.repo_root)

    sha7 = failing_sha[:7]
    branch = f"fix/ci-main-{sha7}"
    fingerprint = f"ci-main:{workflow_name}:{sha7}"
    wf_label = workflow_name or "workflow"

    def _file_incident(detail: str) -> dict[str, Any]:
        return incidents.file_incident_issue(
            cfg,
            source="ci_heal",
            fingerprint=fingerprint,
            title=f"CI failure on {cfg.default_branch}: {wf_label} ({sha7})",
            detail=detail,
            failing_sha=failing_sha,
            gh_bin=gh_bin,
            runner=runner,
        )

    try:
        with exclusive_lock(lock_path, repo_root=cfg.repo_root):
            state = _read_state(state_path)
            main_attempts = dict(state.get("main_heal_attempts") or {})
            attempts = int(main_attempts.get(failing_sha, 0))
            if dry_run:
                return {
                    "project": cfg.project,
                    "state": "dry_run",
                    "branch": branch,
                    "run_id": run_id,
                    "failing_sha": failing_sha,
                    "attempts": attempts,
                }

            safe_summary = ci_summary.strip()[:3500]
            if safe_summary and scan_content(
                "<content>", safe_summary.encode("utf-8"), cfg=cfg, check_path_allowlist=False
            ):
                safe_summary = "CI failure detail omitted by commit-safety scan."

            if attempts >= int(cfg.autofix.max_ci_heal_attempts):
                msg = (
                    f"Main-CI self-heal budget exhausted ({attempts}/{cfg.autofix.max_ci_heal_attempts}) "
                    f"for `{wf_label}` on `{sha7}` (run `{run_id}`)."
                )
                detail = f"{msg}\n\n{safe_summary}" if safe_summary else msg
                inc = _file_incident(detail)
                status = {
                    "project": cfg.project,
                    "state": "needs_human",
                    "reason": "heal_budget_exhausted",
                    "branch": branch,
                    "run_id": run_id,
                    "failing_sha": failing_sha,
                    "incident_filed": True,
                    "incident": inc,
                    "ts": _now_iso(),
                }
                atomic_private_json(status_path, status, repo_root=cfg.repo_root)
                return status

            main_attempts[failing_sha] = attempts + 1
            state["main_heal_attempts"] = main_attempts
            atomic_private_json(state_path, state, repo_root=cfg.repo_root)

            gh = resolve_gh_bin(gh_bin)
            cfg.paths.worktree_root.mkdir(parents=True, exist_ok=True)
            wt = cfg.paths.worktree_root / f"heal-main-{sha7}"
            if wt.exists():
                runner(
                    ["git", "worktree", "remove", "--force", str(wt)],
                    cwd=cfg.repo_root,
                    check=False,
                    capture_output=True,
                    text=True,
                )
            base_ref = f"{cfg.ops.remote}/{cfg.default_branch}"
            runner(
                ["git", "fetch", cfg.ops.remote, cfg.default_branch],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )

            is_sensitive = lambda p: tier1_safety.is_sensitive_code_path(p, cfg.autofix.test_path_prefixes)
            try:
                runner(
                    ["git", "worktree", "add", "-B", branch, str(wt), base_ref],
                    cwd=cfg.repo_root,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                pre_heal_sha = runner(
                    ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
                ).stdout.strip()
                prompt = (
                    f"[main-ci | {wf_label} | {sha7} | ci_fix]\n"
                    f"Fix the failing CI workflow on `{cfg.default_branch}` (run `{run_id}`) "
                    f"without modifying high-risk paths or weakening tests.\n"
                    f"Failure summary:\n{safe_summary}\n\n"
                    f"Return JSON {{status,summary}}.\n{_HEADLESS_WRITE_RULES}"
                )
                out = _invoke_phase(
                    wt, cfg, "ci_fix", prompt, step_up=(attempts > 0), agy_bin=agy_bin, runner=runner
                )
                dirty_chk = runner(
                    ["git", "status", "--porcelain"], cwd=wt, check=True, capture_output=True, text=True
                )
                if dirty_chk.stdout.strip():
                    runner(["git", "add", "-A"], cwd=wt, check=True, capture_output=True, text=True)
                    runner(
                        ["git", "commit", "-m", f"fix(ci): repair {wf_label} on {cfg.default_branch} ({sha7})"],
                        cwd=wt,
                        check=True,
                        capture_output=True,
                        text=True,
                    )
                post_fix_sha = runner(
                    ["git", "rev-parse", "HEAD"], cwd=wt, check=True, capture_output=True, text=True
                ).stdout.strip()
                if post_fix_sha == pre_heal_sha:
                    raise ValueError("ci_fix_no_changes_committed")

                validate_diff_guardrails(wt, cfg, base_ref=pre_heal_sha, phase="green", runner=runner)
                delta_proc = runner(
                    ["git", "diff", "--name-only", f"{pre_heal_sha}..HEAD"],
                    cwd=wt,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                delta_files = sorted(
                    {line.strip() for line in (delta_proc.stdout or "").splitlines() if line.strip()}
                )
                protected_delta = [
                    p
                    for p in delta_files
                    if matches_any_path(p, cfg.never_auto_ship_paths) or is_sensitive(p)
                ]
                if protected_delta:
                    raise SafetyViolation(f"never_auto_ship_path_touched: {protected_delta}")

                ok, verify_msg = run_verify(
                    wt, cfg, tier="1", env=auto_heal.hermetic_ci_env(), runner=runner
                )
                if not ok:
                    raise ValueError(f"tier1_verify_failed: {verify_msg}")
                if cfg.verify.smoke:
                    from dev_infra import smoke

                    sm = smoke.run_smoke(wt, runner=runner)
                    if not sm.get("ok"):
                        raise ValueError(f"smoke_failed: {sm.get('detail', '')}")

                runner(
                    ["git", "push", "--force-with-lease", "-u", cfg.ops.remote, branch],
                    cwd=wt,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                summary_text = _sanitize_error_comment(
                    str(out.get("summary") or "Repaired failing CI."),
                    cfg,
                    max_len=600,
                    default="Repaired failing CI.",
                )
                pr_body = (
                    f"Automated repair for failing `{wf_label}` on `{cfg.default_branch}` "
                    f"(SHA `{sha7}`, run `{run_id}`).\n\n"
                    f"- Summary: {summary_text}\n"
                    f"- Verification: {verify_msg}\n"
                )
                if scan_content("<content>", pr_body.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
                    raise SafetyViolation("outgoing_pr_body_unsafe")
                create_proc = runner(
                    [
                        gh,
                        "pr",
                        "create",
                        "--repo",
                        cfg.repo,
                        "--base",
                        cfg.default_branch,
                        "--head",
                        branch,
                        "--title",
                        f"fix(ci): repair {wf_label} on {cfg.default_branch} ({sha7})",
                        "--body",
                        pr_body,
                    ],
                    cwd=wt,
                    check=True,
                    capture_output=True,
                    text=True,
                )
                pr_num = _extract_pr_number(create_proc.stdout or "")
                if pr_num:
                    _edit_pr_labels(
                        gh,
                        cfg.repo,
                        pr_num,
                        add=[REVIEW_NEEDED],
                        cwd=wt,
                        strict=True,
                        runner=runner,
                    )
                status = {
                    "project": cfg.project,
                    "state": "pr_opened",
                    "pr": pr_num or None,
                    "branch": branch,
                    "run_id": run_id,
                    "failing_sha": failing_sha,
                    "attempt": attempts + 1,
                    "ts": _now_iso(),
                }
            except Exception as exc:
                safe_err = _sanitize_error_comment(str(exc), cfg)
                max_attempts = max(1, int(cfg.autofix.max_ci_heal_attempts))
                attempt_num = attempts + 1
                if not isinstance(exc, SafetyViolation) and attempt_num < max_attempts:
                    status = {
                        "project": cfg.project,
                        "state": "deferred_retry",
                        "branch": branch,
                        "run_id": run_id,
                        "failing_sha": failing_sha,
                        "attempt": attempt_num,
                        "max_attempts": max_attempts,
                        "error": safe_err,
                        "incident_filed": False,
                        "retrying": True,
                        "ts": _now_iso(),
                    }
                else:
                    inc_detail = f"Main-CI self-heal attempt {attempt_num} failed: {safe_err}"
                    if safe_summary:
                        inc_detail = f"{inc_detail}\n\n{safe_summary}"
                    inc = _file_incident(inc_detail)
                    status = {
                        "project": cfg.project,
                        "state": "heal_failed",
                        "branch": branch,
                        "run_id": run_id,
                        "failing_sha": failing_sha,
                        "attempt": attempt_num,
                        "error": safe_err,
                        "incident_filed": True,
                        "incident": inc,
                        "ts": _now_iso(),
                    }
            finally:
                if wt.exists():
                    runner(
                        ["git", "worktree", "remove", "--force", str(wt)],
                        cwd=cfg.repo_root,
                        check=False,
                        capture_output=True,
                        text=True,
                    )

            atomic_private_json(status_path, status, repo_root=cfg.repo_root)
            return status
    except LockBusy:
        return {"project": cfg.project, "state": "busy", "ts": _now_iso()}


def coder_main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Specialized Coder worker (issues + PR revisions).")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--design-only", action="store_true")
    p_run.add_argument("--issue", type=int, default=None)
    p_run.add_argument("--pr", type=int, default=None)
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = state_paths(cfg)
        atomic_private_json(state_path, {"consecutive_failures": 0, "paused": False}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    from dev_infra import design_reviewer

    if args.pr is not None:
        result = run_pr_revision(repo, pr_override=args.pr, dry_run=args.dry_run, arbiter_fn=design_reviewer.run_arbiter)
    elif args.issue is not None or args.design_only:
        result = run_once(
            repo,
            dry_run=args.dry_run,
            design_only=args.design_only,
            issue_override=args.issue,
            split_review=True,
            design_reviewer_fn=design_reviewer.review_design,
        )
    else:
        result = run_pr_revision(repo, dry_run=args.dry_run, arbiter_fn=design_reviewer.run_arbiter)
        if result.get("state") == "idle":
            result = run_once(
                repo,
                dry_run=args.dry_run,
                split_review=True,
                design_reviewer_fn=design_reviewer.review_design,
            )
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("failed", "paused") else 1


def install_launch_agent(
    repo: Path,
    *,
    devkit_bin: str,
    agents_dir: Optional[Path] = None,
    home: Optional[Path] = None,
) -> Path:
    """Install a macOS LaunchAgent for scheduled autofix runs."""
    cfg = load_project_config(repo)
    label = f"{cfg.ops.launchd_prefix}.autofix"
    base_home = Path(home) if home is not None else Path.home()
    wrapper = write_exec_wrapper(
        base_home / f".local/bin/{cfg.project}-autofix.sh",
        [devkit_bin, "autofix", "run", "--repo", str(cfg.repo_root), "--once"],
    )
    log_dir, _, _, _ = state_paths(cfg)
    stdout_log = secure_service_log(log_dir / "launchd.out.log", repo_root=cfg.repo_root)
    stderr_log = secure_service_log(log_dir / "launchd.err.log", repo_root=cfg.repo_root)
    intervals = []
    for hhmm in cfg.autofix.schedule_times:
        h, m = (int(x) for x in hhmm.split(":"))
        intervals.append({"Hour": h, "Minute": m})
    plist = {
        "Label": label,
        "ProgramArguments": [str(wrapper)],
        "StartCalendarInterval": intervals,
        "StandardOutPath": str(stdout_log),
        "StandardErrorPath": str(stderr_log),
        "RunAtLoad": False,
    }
    target_dir = Path(agents_dir) if agents_dir is not None else (base_home / "Library/LaunchAgents")
    return write_launch_agent_plist(target_dir / f"{label}.plist", plist)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Bounded TDD auto-fix and mini-design worker.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("status", "reset", "install"):
        p = sub.add_parser(name)
        p.add_argument("--repo", default=".")
    p_run = sub.add_parser("run")
    p_run.add_argument("--repo", default=".")
    p_run.add_argument("--dry-run", action="store_true")
    p_run.add_argument("--once", action="store_true")
    p_run.add_argument("--design-only", action="store_true")
    p_run.add_argument("--issue", type=int, default=None)
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    cfg = load_project_config(repo)
    if args.cmd == "status":
        print(json.dumps(read_status(cfg), indent=2))
        return 0
    if args.cmd == "reset":
        _, state_path, _, _ = state_paths(cfg)
        atomic_private_json(state_path, {"consecutive_failures": 0, "paused": False}, repo_root=cfg.repo_root)
        print(json.dumps({"project": cfg.project, "reset": True}, indent=2))
        return 0
    if args.cmd == "install":
        devkit_bin = str(Path(__file__).resolve().parents[2] / "bin/devkit")
        plist = install_launch_agent(repo, devkit_bin=devkit_bin)
        print(json.dumps({"installed_plist": str(plist)}, indent=2))
        return 0

    result = run_once(
        repo,
        dry_run=args.dry_run,
        design_only=args.design_only,
        issue_override=args.issue,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("state") not in ("failed", "paused") else 1
