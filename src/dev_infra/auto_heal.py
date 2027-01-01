"""Helpers for hermetic CI checks, failure log excerpts, conflict merges, reship gating, and ops isolation."""

from __future__ import annotations

import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import Any, Callable, Optional, Sequence

from dev_infra.commit_safety import scan_content
from dev_infra.config import ProjectConfig, matches_any_path

_ACTIONS_RUN_URL_RE = re.compile(r"(?:^|/)actions/runs/(\d+)(?:/|\?|#|$)")
_FAILURE_LINE_RE = re.compile(
    r"(?:##\[error\]"
    r"|Traceback \(most recent call last\)"
    r"|\bAssertionError\b"
    r"|\bFAIL(?::|ED\b|URES?\b|\b)"
    r"|\bERROR(?::|\b)"
    r"|\b(?:SyntaxError|ImportError|ModuleNotFoundError|TypeError|ValueError|KeyError|AttributeError|NameError|RuntimeError|OSError|FileNotFoundError)\b"
    r"|Process completed with exit code [1-9]\d*)"
)
_CONFLICT_MARKER_RE = re.compile(r"^(?:<{7}(?:[ \t]|$)|={7}[ \t]*$|>{7}(?:[ \t]|$))", re.MULTILINE)
_RESHIP_CMD_RE = re.compile(r"^\s*/(?:ship|approve)(?:\s|$)", re.IGNORECASE | re.MULTILINE)
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_FAILED_CONCLUSIONS = frozenset(
    {"failure", "timed_out", "cancelled", "action_required", "startup_failure"}
)
_GENERIC_PHRASES = frozenset(
    {
        "failure",
        "failed",
        "error",
        "job failed",
        "check failed",
        "run failed",
        "see logs",
        "view logs",
        "process completed with exit code 1",
    }
)
_OMITTED_CI_LOG_MSG = "CI log excerpt omitted by commit-safety scan."


def hermetic_ci_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Return an env copy reproducing hermetic Ubuntu GHA git/python/UTC settings."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_COUNT"] = "1"
    env["GIT_CONFIG_KEY_0"] = "user.useConfigOnly"
    env["GIT_CONFIG_VALUE_0"] = "true"
    env["TZ"] = "UTC"
    env.pop("PYTHONPATH", None)
    return env


def extract_run_id_from_url(url: str) -> Optional[str]:
    """Extract the numeric GitHub Actions run ID from a workflow run URL."""
    if not url:
        return None
    match = _ACTIONS_RUN_URL_RE.search(url)
    return match.group(1) if match else None


def _bound_chars(text: str, max_chars: int) -> str:
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    sep = "\n...\n"
    if max_chars <= len(sep) + 2:
        return text[-max_chars:]
    head_len = (max_chars - len(sep)) // 2
    tail_len = max_chars - len(sep) - head_len
    return text[:head_len] + sep + text[-tail_len:]


def extract_failure_excerpt(raw_log: str, *, max_chars: int = 3500) -> str:
    """Extract high-signal failure lines with surrounding context, bounded to max_chars."""
    if not raw_log or max_chars <= 0:
        return ""
    lines = raw_log.splitlines()
    if not lines:
        return ""

    before_ctx = 2
    after_ctx = 4
    ranges: list[tuple[int, int]] = []
    for idx, line in enumerate(lines):
        if _FAILURE_LINE_RE.search(line):
            start = max(0, idx - before_ctx)
            end = min(len(lines), idx + after_ctx + 1)
            if ranges and start <= ranges[-1][1]:
                ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
            else:
                ranges.append((start, end))

    if not ranges:
        tail = "\n".join(lines[-40:]).strip()
        return _bound_chars(tail, max_chars)

    chunks = ["\n".join(lines[start:end]) for start, end in ranges]
    excerpt = "\n...\n".join(chunks).strip()
    return _bound_chars(excerpt, max_chars)


def _scrub_text(text: str, cfg: ProjectConfig, *, replacement: str = _OMITTED_CI_LOG_MSG) -> str:
    if not text:
        return ""
    if scan_content("<content>", text.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
        return replacement
    return text


def fetch_failed_ci_log(
    gh: str,
    repo_slug: str,
    *,
    details_url: str = "",
    head_sha: str = "",
    cwd: Path,
    cfg: ProjectConfig,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> str:
    """Fetch, summarize, and fail-closed safety-scrub failed GitHub Actions logs."""
    run_id = extract_run_id_from_url(details_url)
    if not run_id and head_sha:
        list_proc = runner(
            [
                gh,
                "run",
                "list",
                "--repo",
                repo_slug,
                "--commit",
                head_sha,
                "--status",
                "failure",
                "--limit",
                "1",
                "--json",
                "databaseId",
            ],
            cwd=cwd,
            check=False,
            capture_output=True,
            text=True,
        )
        if list_proc.returncode == 0 and list_proc.stdout:
            try:
                items = json.loads(list_proc.stdout)
            except ValueError:
                items = []
            if isinstance(items, list) and items and isinstance(items[0], dict):
                candidate = str(items[0].get("databaseId") or "").strip()
                if candidate.isdigit():
                    run_id = candidate

    if not run_id or not run_id.isdigit():
        return ""

    view_proc = runner(
        [gh, "run", "view", run_id, "--repo", repo_slug, "--log-failed"],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    if view_proc.returncode != 0:
        return ""

    excerpt = extract_failure_excerpt(view_proc.stdout or "")
    if not excerpt:
        return ""
    return _scrub_text(excerpt, cfg)


def _is_generic_check_output(title: str, summary: str, check_name: str) -> bool:
    s = (summary or "").strip()
    t = (title or "").strip()
    if not s and not t:
        return True
    low_n = (check_name or "").strip().lower()

    def _generic(val: str) -> bool:
        low = val.lower().rstrip(".")
        return (
            low in _GENERIC_PHRASES
            or low == low_n
            or low.startswith("process completed with exit code")
            or low.endswith("finished with failure")
        )

    if not s:
        return _generic(t)
    return _generic(s)


def _format_failure_detail(
    gh: str,
    repo_slug: str,
    head_sha: str,
    run: dict[str, Any],
    cwd: Path,
    cfg: ProjectConfig,
    runner: Callable[..., subprocess.CompletedProcess],
    *,
    other_failures: Sequence[str] = (),
) -> str:
    check_name = str(run.get("name") or "check")
    conclusion = str(run.get("conclusion") or "failure").upper()
    output = run.get("output") if isinstance(run.get("output"), dict) else {}
    title = str(output.get("title") or "").strip()
    summary = str(output.get("summary") or "").strip()
    details_url = str(run.get("details_url") or run.get("html_url") or "")

    if _is_generic_check_output(title, summary, check_name):
        excerpt = fetch_failed_ci_log(
            gh,
            repo_slug,
            details_url=details_url,
            head_sha=head_sha,
            cwd=cwd,
            cfg=cfg,
            runner=runner,
        )
        if excerpt:
            detail = f"{check_name} ({conclusion}):\n{excerpt}"
        else:
            fallback = summary or title or f"{check_name} finished with {conclusion}"
            detail = _scrub_text(fallback, cfg)
    else:
        detail = _scrub_text(summary or title, cfg)

    if other_failures:
        extra = ", ".join(other_failures)
        detail = f"{detail}\nOther failing checks: {extra}"
    return _bound_chars(detail, 3800)


def inspect_all_pr_checks(
    gh: str,
    repo_slug: str,
    head_sha: str,
    required_check: str,
    cwd: Path,
    cfg: ProjectConfig,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> tuple[str, str]:
    """Inspect all check-runs for head_sha; fail if required or any sibling check failed."""
    if not head_sha:
        return "PENDING", "missing head_sha"

    proc = runner(
        [gh, "api", f"repos/{repo_slug}/commits/{head_sha}/check-runs?per_page=100"],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return "PENDING", "check-runs query failed"
    try:
        payload = json.loads(proc.stdout or "{}")
    except ValueError:
        return "PENDING", "invalid check-runs JSON"
    if not isinstance(payload, dict):
        return "PENDING", "invalid check-runs payload"

    runs = list(payload.get("check_runs") or [])
    latest_by_name: dict[str, dict[str, Any]] = {}
    for run in runs:
        if not isinstance(run, dict):
            continue
        name = str(run.get("name") or "")
        if not name:
            continue
        prev = latest_by_name.get(name)
        if prev is None or int(run.get("id") or 0) >= int(prev.get("id") or 0):
            latest_by_name[name] = run

    req_matches = [
        run
        for name, run in latest_by_name.items()
        if name == required_check or name.endswith(f" / {required_check}")
    ]
    req_run = (
        sorted(req_matches, key=lambda r: int(r.get("id") or 0))[-1]
        if req_matches
        else None
    )

    failing_runs: list[dict[str, Any]] = []
    if req_run is not None and str(req_run.get("status") or "").lower() == "completed":
        req_conclusion = str(req_run.get("conclusion") or "failure").lower()
        if req_conclusion != "success":
            failing_runs.append(req_run)

    req_name = str(req_run.get("name") or "") if req_run is not None else ""
    for name in sorted(latest_by_name):
        if req_run is not None and name == req_name:
            continue
        run = latest_by_name[name]
        if str(run.get("status") or "").lower() != "completed":
            continue
        if str(run.get("conclusion") or "").lower() in _FAILED_CONCLUSIONS:
            failing_runs.append(run)

    if failing_runs:
        primary = failing_runs[0]
        others = [str(r.get("name") or "check") for r in failing_runs[1:]]
        return (
            "FAILURE",
            _format_failure_detail(
                gh,
                repo_slug,
                head_sha,
                primary,
                cwd,
                cfg,
                runner,
                other_failures=others,
            ),
        )

    if req_run is None:
        return "PENDING", f"missing required check {required_check}"
    if str(req_run.get("status") or "").lower() != "completed":
        return "PENDING", str(req_run.get("name") or required_check)
    return "SUCCESS", str(req_run.get("name") or required_check)


def find_conflict_markers(worktree: Path, relpaths: Sequence[str]) -> list[str]:
    """Return sorted relative file paths still containing git conflict markers."""
    root = worktree.resolve()
    flagged: list[str] = []
    seen: set[str] = set()
    for raw in relpaths:
        rel = str(raw).strip()
        if not rel or rel in seen:
            continue
        seen.add(rel)
        target = root / rel
        try:
            resolved = target.resolve()
        except OSError:
            continue
        if not resolved.is_relative_to(root) or not resolved.is_file():
            continue
        text = resolved.read_text(encoding="utf-8", errors="replace")
        if _CONFLICT_MARKER_RE.search(text):
            flagged.append(rel)
    return sorted(flagged)


def prepare_conflict_merge(
    worktree: Path,
    base_ref: str,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[str]:
    """Start a no-commit merge against base_ref and return sorted unmerged file paths."""
    if not base_ref or base_ref.startswith("-"):
        raise ValueError(f"Invalid merge base ref: {base_ref!r}")
    runner(
        ["git", "merge", "--no-commit", "--no-ff", base_ref],
        cwd=worktree,
        check=False,
        capture_output=True,
        text=True,
    )
    diff_proc = runner(
        ["git", "diff", "--name-only", "--diff-filter=U"],
        cwd=worktree,
        check=False,
        capture_output=True,
        text=True,
    )
    if diff_proc.returncode != 0:
        return []
    return sorted({line.strip() for line in (diff_proc.stdout or "").splitlines() if line.strip()})


def _comment_author_and_body(comment: Any) -> tuple[str, str]:
    if not isinstance(comment, dict):
        return "", ""
    author_obj = comment.get("author")
    if isinstance(author_obj, dict):
        author = str(author_obj.get("login") or "")
    else:
        author = str(author_obj or "")
    return author, str(comment.get("body") or "")


def should_reship_after_heal(
    comments: Sequence[Any],
    labels: set[str],
    cfg: ProjectConfig,
    *,
    mode: str,
    delta_files: Sequence[str],
    clean_rebase: bool,
    pr_files: Sequence[str] = (),
    never_auto_ship_paths: Sequence[str] = (),
    is_sensitive_fn: Optional[Callable[[str], bool]] = None,
) -> tuple[bool, str]:
    """Return (True, reason) only when a healed PR is safe to re-ship after prior owner approval."""
    if not getattr(cfg.autofix, "auto_reship_safe_heals", True):
        return False, "auto_reship_disabled"
    if "auto:needs-human" in labels:
        return False, "needs_human_label"
    if "review:changes-requested" in labels:
        return False, "changes_requested_label"
    if "risk:high" in labels:
        return False, "risk_high_label"

    allowed = set(cfg.allowed_authors)
    if not allowed:
        return False, "no_allowed_authors"
    has_authorized_approval = False
    for comment in comments or ():
        author, body = _comment_author_and_body(comment)
        if author in allowed and _RESHIP_CMD_RE.search(body):
            has_authorized_approval = True
            break
    if not has_authorized_approval:
        return False, "no_authorized_ship_comment"

    if mode == "rebase":
        if not clean_rebase:
            return False, "rebase_not_clean"
        for raw_path in pr_files or ():
            norm = str(raw_path).strip().replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            if not norm:
                continue
            if never_auto_ship_paths and matches_any_path(norm, never_auto_ship_paths):
                return False, f"never_auto_ship_pr:{norm}"
            if is_sensitive_fn is not None and bool(is_sensitive_fn(norm)):
                return False, f"sensitive_pr:{norm}"
        return True, "clean_rebase_after_approval"

    if mode == "ci_fix":
        cleaned = [str(f).strip() for f in delta_files if str(f).strip()]
        if not cleaned:
            return False, "empty_delta"
        for raw_path in cleaned:
            norm = raw_path.replace("\\", "/")
            while norm.startswith("./"):
                norm = norm[2:]
            parts = PurePosixPath(norm).parts
            if not parts or norm.startswith("/") or ".." in parts:
                return False, f"invalid_path:{norm}"
            if matches_any_path(norm, cfg.high_risk_paths):
                return False, f"high_risk_path:{norm}"
            if never_auto_ship_paths and matches_any_path(norm, never_auto_ship_paths):
                return False, f"never_auto_ship_path:{norm}"
            if is_sensitive_fn is not None and bool(is_sensitive_fn(norm)):
                return False, f"sensitive_path:{norm}"
            in_tests = matches_any_path(norm, cfg.autofix.test_path_prefixes)
            is_markdown = norm.lower().endswith(".md")
            if not (in_tests or is_markdown):
                return False, f"non_safe_delta_path:{norm}"
        return True, "safe_ci_fix_delta_after_approval"

    return False, f"unsupported_mode:{mode}"


def inspect_default_branch_ci(
    gh: str,
    repo_slug: str,
    default_branch: str,
    cwd: Path,
    cfg: ProjectConfig,
    *,
    open_prs: Sequence[dict[str, Any]] = (),
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> Optional[dict[str, Any]]:
    """Detect a failing push/workflow_dispatch workflow on default_branch's tip SHA."""
    proc = runner(
        [
            gh,
            "run",
            "list",
            "--repo",
            repo_slug,
            "--branch",
            default_branch,
            "--limit",
            "10",
            "--json",
            "databaseId,workflowName,event,headSha,status,conclusion,url",
        ],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not proc.stdout:
        return None
    try:
        raw_runs = json.loads(proc.stdout)
    except ValueError:
        return None
    if not isinstance(raw_runs, list):
        return None

    branch_runs = [
        r
        for r in raw_runs
        if isinstance(r, dict)
        and str(r.get("event") or "") in ("push", "workflow_dispatch")
        and str(r.get("headSha") or "").strip()
    ]
    if not branch_runs:
        return None

    remote_ref = f"origin/{default_branch}"
    rev_proc = runner(
        ["git", "rev-parse", "--verify", "--quiet", remote_ref],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    remote_sha = (rev_proc.stdout or "").strip() if rev_proc.returncode == 0 else ""
    if remote_sha and _HEX_SHA_RE.fullmatch(remote_sha):
        tip_sha = remote_sha
    else:
        tip_sha = str(branch_runs[0].get("headSha") or "").strip()

    fix_branch = f"fix/ci-main-{tip_sha[:7]}"
    for pr in open_prs or ():
        if isinstance(pr, dict) and str(pr.get("headRefName") or "") == fix_branch:
            return None

    latest_by_workflow: dict[str, dict[str, Any]] = {}
    for run in branch_runs:
        if str(run.get("headSha") or "").strip() != tip_sha:
            continue
        wf = str(run.get("workflowName") or "")
        prev = latest_by_workflow.get(wf)
        if prev is None or int(run.get("databaseId") or 0) >= int(prev.get("databaseId") or 0):
            latest_by_workflow[wf] = run

    failures = [
        run
        for run in latest_by_workflow.values()
        if str(run.get("status") or "").lower() == "completed"
        and str(run.get("conclusion") or "").lower() == "failure"
    ]
    if not failures:
        return None

    failures.sort(key=lambda r: int(r.get("databaseId") or 0), reverse=True)
    chosen = failures[0]
    run_id = str(chosen.get("databaseId") or "")
    url = str(chosen.get("url") or "")
    failure_summary = fetch_failed_ci_log(
        gh,
        repo_slug,
        details_url=url,
        head_sha=tip_sha,
        cwd=cwd,
        cfg=cfg,
        runner=runner,
    )
    return {
        "run_id": run_id,
        "workflow_name": str(chosen.get("workflowName") or ""),
        "head_sha": tip_sha,
        "url": url,
        "failure_summary": failure_summary,
    }


def should_autopilot_manage_ops(
    cfg: ProjectConfig,
    *,
    kind: str,
    agents_dir: Optional[Path] = None,
) -> tuple[bool, str]:
    """Decide whether host autopilot should manage deploy or watchdog for a project."""
    if kind not in ("deploy", "watchdog"):
        raise ValueError(f"Unsupported ops kind: {kind!r}")

    explicit = getattr(cfg.ops, f"autopilot_manage_{kind}", None)
    if isinstance(explicit, bool):
        return (explicit, "explicit_enabled" if explicit else "explicit_disabled")

    target_agents = Path(agents_dir) if agents_dir is not None else (Path.home() / "Library/LaunchAgents")
    plist_path = target_agents / f"{cfg.ops.launchd_prefix}.{kind}.plist"
    if plist_path.exists():
        return False, "external_launch_agent"

    if kind == "deploy":
        has_live = bool(cfg.paths.live_checkout and (cfg.paths.live_checkout / ".git").is_dir())
        if not (has_live or cfg.ops.start_command):
            return False, "no_live_service"
    elif kind == "watchdog":
        if not cfg.ops.health_url:
            return False, "no_health_url"

    return True, "managed"


_QUOTA_TOKENS = ("resource_exhausted", "code 429", 'error_code":429', "quota reached", "rate limit")
_RESETS_IN_RE = re.compile(r"resets\s+in\s+(?:(\d+)h)?\s*(?:(\d+)m)?\s*(?:(\d+)s)?", re.IGNORECASE)
_ESCALATION_MARKER_RE = re.compile(r"<!--\s*devkit-escalation:\s*([^>]+?)\s*-->")
_BLOCKING_ESCALATION_TOKENS = ("auto:needs-human", "needs human", "disputed")


def is_quota_error(text_or_exc: Any) -> bool:
    """Return True if an exception or message indicates a retryable quota/429 limit."""
    low = str(text_or_exc or "").lower()
    return any(tok in low for tok in _QUOTA_TOKENS)


def parse_quota_cooldown_seconds(text: str, default: int = 1800) -> int:
    """Parse 'Resets in XhYmZs' cooldown hint, clamped to [300, 3900] seconds."""
    m = _RESETS_IN_RE.search(str(text or ""))
    if not m or not any(m.groups()):
        return default
    secs = int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3) or 0)
    return max(300, min(3900, secs)) if secs > 0 else default


def render_escalation_marker(
    kind: str, *, base_sha: str = "", dev_infra_sha: str = "", sha: str = "", restore_label: str = ""
) -> str:
    """Render an HTML marker tagging a non-security auto:needs-human escalation."""
    parts = [f"kind={kind}"]
    for k, v in (("base_sha", base_sha), ("dev_infra_sha", dev_infra_sha), ("sha", sha), ("restore_label", restore_label)):
        if v:
            parts.append(f"{k}={v}")
    return f"<!-- devkit-escalation: {' '.join(parts)} -->"


def parse_latest_escalation_marker(
    comments: Sequence[Any], *, allowed_authors: Sequence[str] = (), head_sha: str = ""
) -> Optional[dict[str, str]]:
    """Return fields from the latest non-superseded allowed-author escalation marker."""
    allowed = set(allowed_authors)
    for comment in reversed(list(comments or ())):
        if not isinstance(comment, dict):
            continue
        author_obj = comment.get("author")
        login = author_obj.get("login") if isinstance(author_obj, dict) else author_obj
        if allowed and (not login or str(login) not in allowed):
            continue
        body = str(comment.get("body") or "")
        matches = list(_ESCALATION_MARKER_RE.finditer(body))
        if not matches:
            if any(tok in body.lower() for tok in _BLOCKING_ESCALATION_TOKENS):
                return None
            continue
        kv = {k.strip(): v.strip() for tok in matches[-1].group(1).split() if "=" in tok for k, _, v in [tok.partition("=")]}
        if head_sha and kv.get("sha") != head_sha:
            return None
        if kv.get("kind") == "recovered":
            return None
        if kv.get("kind"):
            return kv
    return None


def current_dev_infra_sha(
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> str:
    """Return HEAD SHA of the running dev-infra checkout, or empty string on error."""
    root = Path(__file__).resolve().parents[2]
    try:
        proc = runner(["git", "rev-parse", "HEAD"], cwd=root, check=False, capture_output=True, text=True)
    except Exception:
        return ""
    sha = (proc.stdout or "").strip() if proc.returncode == 0 else ""
    return sha if _HEX_SHA_RE.fullmatch(sha) else ""
