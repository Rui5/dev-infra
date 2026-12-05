"""Scaffold .dev-infra.json, reusable GitHub workflows, and lifecycle docs into a project."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Optional, Sequence

from dev_infra.config import CONFIG_FILENAME


def _render_dev_infra_json(project: str, repo_slug: str, owner: str) -> str:
    payload = {
        "project": project,
        "repo": repo_slug,
        "allowed_authors": [owner],
        "default_branch": "main",
        "paths": {
            "worktree_root": f"~/Projects/{project}-work",
            "worker_checkout": f"~/Projects/{project}-worker",
            "live_checkout": f"~/Projects/{project}-live",
            "data_root": f"~/Projects/{project}-data",
        },
        "guards": {
            "protect_main_checkout": True,
            "enable_command_guard": True,
            "use_global_plugin": True,
            "sensitive_path_segments": [f"{project}-data", ".ssh", ".gnupg", ".aws", ".env"],
            "extra_allowed_binaries": [],
            "extra_allowed_scripts": [],
        },
        "commit_safety": {
            "max_file_bytes": 524288,
            "allowed_top_level_paths": None,
            "allowed_root_files": None,
            "allowed_binary_paths": [],
            "private_path_markers": [f"{project}-data"],
        },
        "verify": {
            "tier0": ["python3", "-m", "unittest", "discover", "-s", "tests"],
            "tier1": ["python3", "-m", "unittest", "discover", "-s", "tests"],
            "tier2": None,
            "eval": None,
        },
        "high_risk_paths": ["AGENTS.md", CONFIG_FILENAME, "configs/"],
        "roadmap": {
            "path": "docs/ROADMAP.md",
            "marker_prefix": project,
            "section_heading": "## Live GitHub Issue Tracker (Auto-Synced)",
            "transient_labels": ["auto:in-progress"],
        },
        "autofix": {
            "agy_project": f"{project}-worker",
            "test_path_prefixes": ["tests/"],
            "behavioral_paths": [],
            "max_open_auto_prs": 2,
            "max_non_test_loc": 400,
        },
        "ops": {
            "launchd_prefix": f"org.{project}",
            "remote": "origin",
            "poll_interval_seconds": 120,
            "watchdog_interval_seconds": 300,
            "health_url": None,
            "start_command": None,
            "stop_command": None,
            "app_reload_paths": ["src/"],
            "manual_reload_paths": ["AGENTS.md", CONFIG_FILENAME, "configs/"],
            "managed_agents": [f"org.{project}.watchdog", f"org.{project}.deploy"],
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def scaffold_project(
    target_dir: Path,
    *,
    project: str,
    repo_slug: str,
    owner: str = "Rui5",
    infra_ref: str = "Rui5/dev-infra@v1",
    with_roadmap_sync: bool = True,
    with_local_plugin: bool = False,
    overwrite: bool = False,
) -> list[Path]:
    """Write starter config, caller GitHub workflows, PR template, and docs into target_dir."""
    root = Path(target_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    infra_repo, _, ref = infra_ref.partition("@")
    ref = ref or "main"

    files: dict[str, str] = {
        CONFIG_FILENAME: _render_dev_infra_json(project, repo_slug, owner),
        ".github/PULL_REQUEST_TEMPLATE.md": (
            "## 5-Line Review Packet\n\n"
            "1. **What changed & why:**\n   -\n"
            "2. **Risk tier & security impact:** (`Tier 1 — High Risk` / `Tier 2 — Behavioral` / `Tier 3 — Low Risk`)\n   -\n"
            "3. **Checks run & exact results:**\n"
            "   - [ ] `devkit commit-safety --staged` (0 findings)\n"
            "   - [ ] Tier 1 verification passed\n"
            "4. **Remaining manual owner gates:**\n   -\n"
            "5. **Rollback procedure:**\n   - `git revert <merge-commit>`\n"
        ),
        ".github/workflows/tier0-ci.yml": (
            "name: Tier 0 CI\n\n"
            "on:\n"
            "  pull_request:\n    branches: [main]\n"
            "  push:\n    branches: [main]\n\n"
            "permissions:\n  contents: read\n\n"
            "jobs:\n"
            "  tier0-ci:\n"
            f"    uses: {infra_repo}/.github/workflows/reusable-tier0-ci.yml@{ref}\n"
            "    with:\n"
            '      verify_command: "python3 -m unittest discover -s tests"\n'
        ),
        ".github/workflows/pr-auto-merge.yml": (
            "name: Owner PR Auto-Merge\n\n"
            "on:\n"
            "  pull_request_review:\n    types: [submitted]\n"
            "  issue_comment:\n    types: [created]\n\n"
            "permissions:\n"
            "  contents: write\n"
            "  pull-requests: write\n"
            "  checks: read\n"
            "  issues: write\n"
            "  actions: write\n\n"
            "concurrency:\n"
            "  group: ${{ github.repository }}-main-merge\n"
            "  cancel-in-progress: false\n\n"
            "jobs:\n"
            "  auto-merge:\n"
            f"    uses: {infra_repo}/.github/workflows/reusable-pr-auto-merge.yml@{ref}\n"
            "    with:\n"
            f"      allowed_actor: {owner}\n"
            "      required_check: tier0-ci\n"
        ),
        "docs/ROADMAP.md": (
            f"# {project} Roadmap\n\n"
            "## Active Milestones\n\n"
            f"## Live GitHub Issue Tracker (Auto-Synced)\n\n"
            f"<!-- {project}-issues-sync:start -->\n"
            "| Issue | State | Labels | Title |\n"
            "| --- | --- | --- | --- |\n"
            f"<!-- {project}-issues-sync:end -->\n"
        ),
        "docs/DECISIONS.md": f"# {project} Architecture Decision Log\n\nRecord dated architectural decisions here.\n",
    }

    if with_roadmap_sync:
        files[".github/workflows/sync-roadmap-issues.yml"] = (
            "name: Sync Roadmap and GitHub Issues\n\n"
            "on:\n"
            "  push:\n    branches: [main]\n    paths: [docs/ROADMAP.md]\n"
            "  issues:\n    types: [opened, edited, closed, reopened, labeled, unlabeled]\n"
            "  workflow_dispatch:\n    inputs:\n      mode:\n        type: choice\n        default: both\n        options: [both, roadmap-to-issues, issues-to-roadmap]\n\n"
            "permissions:\n  contents: write\n  issues: write\n\n"
            "concurrency:\n  group: ${{ github.repository }}-roadmap-sync\n  cancel-in-progress: false\n\n"
            "jobs:\n"
            "  sync:\n"
            f"    uses: {infra_repo}/.github/workflows/reusable-roadmap-sync.yml@{ref}\n"
            "    with:\n"
            f"      allowed_actor: {owner}\n"
            "      mode: ${{ inputs.mode || 'both' }}\n"
        )

    if with_local_plugin:
        files[".agents/plugins.json"] = (
            json.dumps({"entries": [{"path": "~/Projects/dev-infra/plugins"}]}, indent=2) + "\n"
        )

    written: list[Path] = []
    for rel, content in files.items():
        dest = root / rel
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        written.append(dest)
    return written


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Initialize a project with .dev-infra.json, workflows, and docs.")
    parser.add_argument("target", nargs="?", default=".", help="Target project directory (default: cwd)")
    parser.add_argument("--project", required=True, help="Short lowercase project slug (e.g. my-app)")
    parser.add_argument("--repo", required=True, help="GitHub owner/repo slug (e.g. Rui5/my-app)")
    parser.add_argument("--owner", default="Rui5", help="GitHub owner username for auto-merge/autofix")
    parser.add_argument("--infra-ref", default="Rui5/dev-infra@v1", help="Reusable workflow ref")
    parser.add_argument("--no-roadmap-sync", action="store_true")
    parser.add_argument("--with-local-plugin", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)

    written = scaffold_project(
        Path(args.target),
        project=args.project,
        repo_slug=args.repo,
        owner=args.owner,
        infra_ref=args.infra_ref,
        with_roadmap_sync=not args.no_roadmap_sync,
        with_local_plugin=args.with_local_plugin,
        overwrite=args.overwrite,
    )
    print(json.dumps({"written": [str(p) for p in written]}, indent=2))
    return 0
