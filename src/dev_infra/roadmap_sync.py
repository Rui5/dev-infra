"""Split-ownership two-way sync between a project roadmap and GitHub Issues."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra.commit_safety import scan_content
from dev_infra.config import ProjectConfig, load_project_config
from dev_infra.ship_pr import resolve_gh_bin

ISSUE_LINK_RE = re.compile(
    r"\[#(\d+)\]\(https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/\1\)"
)
_NUMBERED_ITEM_RE = re.compile(r"^\s*\d+\.\s+\*\*(.+?)\*\*:?\s*(.*)$")


class SafetyViolation(ValueError):
    """Raised when roadmap or GitHub issue content fails commit-safety checks."""


@dataclass(frozen=True)
class RoadmapEntry:
    issue_number: int
    section: str
    title: str
    summary: str


@dataclass(frozen=True)
class UnlinkedItem:
    section: str
    title: str
    line_number: int


@dataclass(frozen=True)
class ParsedRoadmap:
    entries_by_issue: dict[int, list[RoadmapEntry]]
    unlinked_items: list[UnlinkedItem]
    has_issues_markers: bool
    marker_error: Optional[str]


def markers_for_config(cfg: ProjectConfig) -> tuple[str, str, str, str]:
    prefix = cfg.roadmap.marker_prefix
    return (
        f"<!-- {prefix}-roadmap-sync:start -->",
        f"<!-- {prefix}-roadmap-sync:end -->",
        f"<!-- {prefix}-issues-sync:start -->",
        f"<!-- {prefix}-issues-sync:end -->",
    )


def parse_roadmap(text: str, cfg: ProjectConfig) -> ParsedRoadmap:
    """Parse linked roadmap entries, unlinked numbered items, and auto-sync marker integrity."""
    _, _, issues_start, issues_end = markers_for_config(cfg)
    start_count = text.count(issues_start)
    end_count = text.count(issues_end)
    marker_error: Optional[str] = None
    has_markers = False
    if start_count == 1 and end_count == 1:
        if text.index(issues_start) < text.index(issues_end):
            has_markers = True
        else:
            marker_error = f"{issues_end} appears before {issues_start}"
    elif start_count > 0 or end_count > 0:
        marker_error = f"Mismatched markers ({start_count} start, {end_count} end)"

    entries_by_issue: dict[int, list[RoadmapEntry]] = {}
    unlinked: list[UnlinkedItem] = []
    in_sync_block = False
    section = "General"

    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped == issues_start:
            in_sync_block = True
            continue
        if stripped == issues_end:
            in_sync_block = False
            continue
        if in_sync_block:
            continue
        if stripped.startswith("## "):
            section = stripped[3:].strip()
            continue
        match = _NUMBERED_ITEM_RE.match(line)
        if not match:
            continue
        title = match.group(1).strip()
        rest = match.group(2).strip()
        issue_nums = [int(m.group(1)) for m in ISSUE_LINK_RE.finditer(line)]
        if not issue_nums:
            unlinked.append(UnlinkedItem(section=section, title=title, line_number=lineno))
            continue
        for num in issue_nums:
            entries_by_issue.setdefault(num, []).append(
                RoadmapEntry(issue_number=num, section=section, title=title, summary=rest or title)
            )

    return ParsedRoadmap(
        entries_by_issue=entries_by_issue,
        unlinked_items=unlinked,
        has_issues_markers=has_markers,
        marker_error=marker_error,
    )


def render_issue_callout(entries: Sequence[RoadmapEntry], cfg: ProjectConfig) -> str:
    """Render the managed roadmap summary block injected into a GitHub issue body."""
    rm_start, rm_end, _, _ = markers_for_config(cfg)
    lines = [rm_start, f"> **Roadmap status** (`{cfg.roadmap.path}`):"]
    for item in entries:
        lines.append(f"> - **{item.section}**: {item.title}")
    lines.append(rm_end)
    return "\n".join(lines)


def upsert_managed_block(body: str, block: str, start_marker: str, end_marker: str) -> str:
    """Insert or replace a marker-bounded managed block while preserving surrounding user text."""
    if start_marker in body and end_marker in body:
        s_idx = body.index(start_marker)
        e_idx = body.index(end_marker) + len(end_marker)
        if s_idx < e_idx:
            return body[:s_idx] + block + body[e_idx:]
    trimmed = body.rstrip()
    if not trimmed:
        return block + "\n"
    return trimmed + "\n\n" + block + "\n"


def render_issues_table(issues: Sequence[dict[str, Any]], cfg: ProjectConfig) -> str:
    """Render the live GitHub issue tracker markdown table."""
    _, _, issues_start, issues_end = markers_for_config(cfg)
    transient = set(cfg.roadmap.transient_labels)
    rows = [
        issues_start,
        "| Issue | State | Labels | Title |",
        "| --- | --- | --- | --- |",
    ]
    ordered = sorted(
        issues,
        key=lambda item: (0 if str(item.get("state", "")).upper() == "OPEN" else 1, int(item.get("number", 0))),
    )
    for item in ordered:
        num = int(item["number"])
        url = str(item.get("url") or f"https://github.com/{cfg.repo}/issues/{num}")
        state = str(item.get("state") or "OPEN").upper()
        raw_labels = item.get("labels") or []
        label_names = [
            (lbl["name"] if isinstance(lbl, dict) else str(lbl))
            for lbl in raw_labels
        ]
        filtered = [name for name in sorted(label_names) if name and name not in transient]
        title = str(item.get("title") or "").replace("|", "\\|").strip()
        rows.append(f"| [#{num}]({url}) | {state} | {', '.join(filtered) or '—'} | {title} |")
    rows.append(issues_end)
    return "\n".join(rows)


def update_roadmap_with_issues(roadmap_text: str, issues: Sequence[dict[str, Any]], cfg: ProjectConfig) -> str:
    """Update or append the managed live issue table inside roadmap_text."""
    _, _, issues_start, issues_end = markers_for_config(cfg)
    table = render_issues_table(issues, cfg)
    if issues_start in roadmap_text and issues_end in roadmap_text:
        return upsert_managed_block(roadmap_text, table, issues_start, issues_end)
    trimmed = roadmap_text.rstrip()
    return f"{trimmed}\n\n{cfg.roadmap.section_heading}\n\n{table}\n"


def check_roadmap_offline(
    roadmap_text: str,
    cfg: ProjectConfig,
    *,
    baseline_text: Optional[str] = None,
) -> dict[str, Any]:
    """Validate roadmap commit safety, marker integrity, and newly added unlinked items."""
    findings = scan_content(cfg.roadmap.path, roadmap_text.encode("utf-8"), cfg=cfg)
    parsed = parse_roadmap(roadmap_text, cfg)
    new_unlinked = list(parsed.unlinked_items)
    if baseline_text is not None:
        base_titles = {(u.section, u.title) for u in parse_roadmap(baseline_text, cfg).unlinked_items}
        new_unlinked = [u for u in parsed.unlinked_items if (u.section, u.title) not in base_titles]
    errors: list[str] = []
    if findings:
        errors.extend(f"commit-safety [{f.rule}]: {f.detail}" for f in findings)
    if parsed.marker_error:
        errors.append(f"marker integrity error: {parsed.marker_error}")
    if new_unlinked:
        errors.append(
            "newly added roadmap items without GitHub issue links: "
            + ", ".join(f"{u.title} (line {u.line_number})" for u in new_unlinked)
        )
    return {
        "ok": not errors,
        "errors": errors,
        "linked_issues": sorted(parsed.entries_by_issue),
        "new_unlinked_count": len(new_unlinked),
    }


def _fetch_issues(
    repo_slug: str,
    *,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[dict[str, Any]]:
    gh = resolve_gh_bin(gh_bin)
    proc = runner(
        [
            gh,
            "issue",
            "list",
            "--repo",
            repo_slug,
            "--state",
            "all",
            "--limit",
            "200",
            "--json",
            "number,title,state,labels,url,body",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout or "[]")


def sync_roadmap_to_issues(
    repo: Path,
    *,
    repo_slug: Optional[str] = None,
    apply: bool = False,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    cfg = load_project_config(repo)
    slug = repo_slug or cfg.repo
    if not slug:
        raise ValueError("GitHub repo slug required (--repo or .dev-infra.json['repo'])")
    rm_path = repo / cfg.roadmap.path
    text = rm_path.read_text(encoding="utf-8")
    parsed = parse_roadmap(text, cfg)
    issues = _fetch_issues(slug, gh_bin=gh_bin, runner=runner)
    by_num = {int(i["number"]): i for i in issues}
    rm_start, rm_end, _, _ = markers_for_config(cfg)
    updated: list[int] = []
    gh = resolve_gh_bin(gh_bin) if apply else ""

    for num, entries in sorted(parsed.entries_by_issue.items()):
        issue = by_num.get(num)
        if not issue:
            continue
        callout = render_issue_callout(entries, cfg)
        old_body = str(issue.get("body") or "")
        new_body = upsert_managed_block(old_body, callout, rm_start, rm_end)
        if new_body == old_body:
            continue
        if scan_content("<content>", new_body.encode("utf-8"), cfg=cfg, check_path_allowlist=False):
            raise SafetyViolation(f"Outgoing body for issue #{num} failed commit-safety scan")
        updated.append(num)
        if apply:
            runner(
                [gh, "issue", "edit", str(num), "--repo", slug, "--body", new_body],
                check=True,
                capture_output=True,
                text=True,
            )
    return {"mode": "roadmap-to-issues", "apply": apply, "updated_issues": updated}


def sync_issues_to_roadmap(
    repo: Path,
    *,
    repo_slug: Optional[str] = None,
    apply: bool = False,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    cfg = load_project_config(repo)
    slug = repo_slug or cfg.repo
    if not slug:
        raise ValueError("GitHub repo slug required (--repo or .dev-infra.json['repo'])")
    rm_path = repo / cfg.roadmap.path
    old_text = rm_path.read_text(encoding="utf-8")
    issues = _fetch_issues(slug, gh_bin=gh_bin, runner=runner)
    new_text = update_roadmap_with_issues(old_text, issues, cfg)
    changed = new_text != old_text
    if changed:
        findings = scan_content(cfg.roadmap.path, new_text.encode("utf-8"), cfg=cfg)
        if findings:
            raise SafetyViolation(f"Updated {cfg.roadmap.path} failed commit-safety scan")
        if apply:
            rm_path.write_text(new_text, encoding="utf-8")
    return {"mode": "issues-to-roadmap", "apply": apply, "changed": changed, "issue_count": len(issues)}


_PAREN_GROUP_RE = re.compile(r"\(([^()]+)\)")
_VALID_TAG_RE = re.compile(r"^(?:risk:(?:high|medium|low)|auto:(?:design|ready)|type:feature)$")


def _infer_issue_labels(line: str, default_label: str) -> list[str]:
    labels: list[str] = []
    for group in _PAREN_GROUP_RE.findall(line):
        for token in re.split(r"[,;\s]+", group.strip()):
            if _VALID_TAG_RE.match(token) and token not in labels:
                labels.append(token)
    has_auto = any(lbl.startswith("auto:") for lbl in labels)
    if not has_auto:
        inferred = "auto:design" if "risk:high" in labels else default_label
        if inferred not in labels:
            labels.insert(0, inferred)
    return labels


def _parse_created_issue_number(output: str) -> int:
    for token in reversed(output.strip().rstrip("/").split("/")):
        if token.isdigit():
            return int(token)
    return 0


def create_issues_from_roadmap(
    repo: Path,
    *,
    repo_slug: Optional[str] = None,
    apply: bool = False,
    default_label: str = "auto:ready",
    write_roadmap: bool = True,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Promote unlinked numbered ROADMAP items into GitHub Issues, deduping by title and rewriting [#N] links."""
    cfg = load_project_config(repo)
    slug = repo_slug or cfg.repo
    if not slug:
        raise ValueError("GitHub repo slug required (--repo or .dev-infra.json['repo'])")
    rm_path = repo / cfg.roadmap.path
    text = rm_path.read_text(encoding="utf-8")
    parsed = parse_roadmap(text, cfg)
    if parsed.marker_error:
        raise SafetyViolation(f"Marker integrity error in {cfg.roadmap.path}: {parsed.marker_error}")
    if scan_content(cfg.roadmap.path, text.encode("utf-8"), cfg=cfg):
        raise SafetyViolation(f"{cfg.roadmap.path} failed commit-safety scan")

    existing = _fetch_issues(slug, gh_bin=gh_bin, runner=runner)
    by_title = {
        str(item.get("title") or "").strip().lower(): int(item["number"])
        for item in existing
        if item.get("title") and item.get("number")
    }

    lines = text.splitlines()
    planned: list[dict[str, Any]] = []
    created_issues: list[int] = []
    linked_existing: list[int] = []
    gh = resolve_gh_bin(gh_bin) if apply else ""

    for item in parsed.unlinked_items:
        idx = item.line_number - 1
        if idx < 0 or idx >= len(lines):
            continue
        raw_line = lines[idx]
        labels = _infer_issue_labels(raw_line, default_label)
        norm_title = item.title.strip().lower()
        body = (
            f"Promoted from `{cfg.roadmap.path}` ({item.section}).\n\n"
            f"Context:\n> {raw_line.strip()}\n"
        )
        if scan_content("<content>", f"{item.title}\n{body}".encode("utf-8"), cfg=cfg, check_path_allowlist=False):
            raise SafetyViolation(f"Outgoing issue content for '{item.title}' failed commit-safety scan")

        if norm_title in by_title:
            num = by_title[norm_title]
            linked_existing.append(num)
            lines[idx] = f"{raw_line.rstrip()} ([#{num}](https://github.com/{slug}/issues/{num}))"
            continue

        planned.append({"title": item.title, "section": item.section, "labels": labels})
        if apply:
            cmd = [gh, "issue", "create", "--repo", slug, "--title", item.title, "--body", body]
            for lbl in labels:
                cmd.extend(["--label", lbl])
            proc = runner(cmd, check=True, capture_output=True, text=True)
            num = _parse_created_issue_number(proc.stdout or "")
            if num:
                created_issues.append(num)
                by_title[norm_title] = num
                lines[idx] = f"{raw_line.rstrip()} ([#{num}](https://github.com/{slug}/issues/{num}))"

    if apply and write_roadmap and (created_issues or linked_existing):
        new_text = "\n".join(lines) + ("\n" if text.endswith("\n") else "")
        if scan_content(cfg.roadmap.path, new_text.encode("utf-8"), cfg=cfg):
            raise SafetyViolation(f"Updated {cfg.roadmap.path} failed commit-safety scan")
        rm_path.write_text(new_text, encoding="utf-8")

    return {
        "mode": "create-issues",
        "apply": apply,
        "planned": planned,
        "created_issues": created_issues,
        "linked_existing": linked_existing,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Two-way split-ownership sync between ROADMAP.md and GitHub Issues.")
    parser.add_argument("action", choices=("roadmap-to-issues", "issues-to-roadmap", "create-issues", "check"))
    parser.add_argument("--repo-dir", default=".", help="Local git repo directory (default: cwd)")
    parser.add_argument("--repo", dest="repo_slug", default=None, help="GitHub owner/name override")
    parser.add_argument("--create-issues", action="store_true", help="Create GitHub issues for unlinked items before syncing")
    parser.add_argument("--default-label", default="auto:ready", help="Default queue label when creating issues")
    parser.add_argument("--apply", action="store_true", help="Write changes (default is dry-run)")
    args = parser.parse_args(argv)

    repo_dir = Path(args.repo_dir).resolve()
    try:
        if args.action == "check":
            cfg = load_project_config(repo_dir)
            text = (repo_dir / cfg.roadmap.path).read_text(encoding="utf-8")
            result = check_roadmap_offline(text, cfg)
            print(json.dumps(result, indent=2))
            return 0 if result["ok"] else 1
        if args.action == "create-issues":
            result = create_issues_from_roadmap(
                repo_dir,
                repo_slug=args.repo_slug,
                apply=args.apply,
                default_label=args.default_label,
            )
        elif args.action == "roadmap-to-issues":
            created: Optional[dict[str, Any]] = None
            if args.create_issues:
                created = create_issues_from_roadmap(
                    repo_dir,
                    repo_slug=args.repo_slug,
                    apply=args.apply,
                    default_label=args.default_label,
                )
            result = sync_roadmap_to_issues(repo_dir, repo_slug=args.repo_slug, apply=args.apply)
            if created is not None:
                result["created"] = created
        else:
            result = sync_issues_to_roadmap(repo_dir, repo_slug=args.repo_slug, apply=args.apply)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0
