"""Deduplicated GitHub incident issue filing for watchdog and deploy-watcher failures."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
from typing import Any, Callable, Optional

from dev_infra.commit_safety import scan_content
from dev_infra.config import ProjectConfig
from dev_infra.ops_notify import send_ops_notification
from dev_infra.ship_pr import resolve_gh_bin


def _extract_issue_number(url: str) -> int:
    for token in reversed(url.strip().rstrip("/").split("/")):
        if token.isdigit():
            return int(token)
    return 0


def file_incident_issue(
    cfg: ProjectConfig,
    *,
    source: str,
    fingerprint: str,
    title: str,
    detail: str,
    failing_sha: Optional[str] = None,
    gh_bin: Optional[str] = None,
    notify: bool = True,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Create or comment on a deduplicated incident issue with fail-closed secret scrubbing."""
    if not cfg.repo:
        return {"action": "skipped", "reason": "no_repo_configured"}

    marker = f"<!-- devkit-incident: {fingerprint} -->"
    safe_title = title.strip()[:120]
    if scan_content("<content>", safe_title.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
        safe_title = f"[{source}] Automated operational incident"

    safe_detail = (detail or "").strip()[:1000]
    if scan_content("<content>", safe_detail.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
        safe_detail = "Sanitized detail omitted because automated commit-safety scan flagged content."

    stamp = datetime.now(timezone.utc).isoformat()
    gh = resolve_gh_bin(gh_bin)
    list_proc = runner(
        [gh, "issue", "list", "--repo", cfg.repo, "--state", "open", "--limit", "100", "--json", "number,body,url,labels"],
        cwd=cfg.repo_root,
        check=False,
        capture_output=True,
        text=True,
    )
    existing_issues = json.loads(list_proc.stdout or "[]") if list_proc.returncode == 0 else []
    for item in existing_issues:
        if marker in str(item.get("body") or ""):
            num = int(item["number"])
            url = str(item.get("url") or f"https://github.com/{cfg.repo}/issues/{num}")
            comment_body = f"Incident recurred at `{stamp}` (`{source}`).\n\n{safe_detail}"
            runner(
                [gh, "issue", "comment", str(num), "--repo", cfg.repo, "--body", comment_body],
                cwd=cfg.repo_root,
                check=False,
                capture_output=True,
                text=True,
            )
            return {"action": "commented", "issue_number": num, "url": url}

    label = "auto:design"
    body_lines = [
        f"Automated incident reported by `{source}` at `{stamp}`.",
        "",
    ]
    if failing_sha:
        body_lines.extend([f"- Failing SHA: `{failing_sha}`", ""])
    body_lines.extend(["**Details:**", safe_detail, "", marker])
    body = "\n".join(body_lines)

    create_proc = runner(
        [gh, "issue", "create", "--repo", cfg.repo, "--title", safe_title, "--body", body, "--label", label],
        cwd=cfg.repo_root,
        check=True,
        capture_output=True,
        text=True,
    )
    url = (create_proc.stdout or "").strip().splitlines()[-1] if (create_proc.stdout or "").strip() else ""
    num = _extract_issue_number(url)
    if notify:
        send_ops_notification(
            f"Incident filed (#{num}): {safe_title}",
            project=cfg.project,
            source=source,
            severity="urgent",
            url=url or None,
            repo=cfg.repo,
            target_kind="issue",
            target_number=num or None,
            runner=runner,
        )
    return {"action": "created", "issue_number": num, "url": url, "label": label}
