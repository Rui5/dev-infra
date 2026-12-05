"""Tests for roadmap_sync and autofix_worker guardrails."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from dev_infra import autofix_worker, roadmap_sync
from dev_infra.config import load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class RoadmapAndAutofixTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_ext = os.environ.get("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY")
        self._old_desk = os.environ.get("DEV_INFRA_DISABLE_DESKTOP_NOTIFY")
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"

    def tearDown(self) -> None:
        for key, old in (
            ("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY", self._old_ext),
            ("DEV_INFRA_DISABLE_DESKTOP_NOTIFY", self._old_desk),
        ):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def test_roadmap_parse_table_render_and_callout_upsert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "demo"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "demo", "repo": "example-owner/demo", "roadmap": {"marker_prefix": "demo"}}),
                encoding="utf-8",
            )
            cfg = load_project_config(repo)
            rm_text = (
                "# Roadmap\n\n## Core\n\n"
                "1. **Ship auth**: tracked in [#12](https://github.com/example-owner/demo/issues/12)\n\n"
                "<!-- demo-issues-sync:start -->\n<!-- demo-issues-sync:end -->\n"
            )
            parsed = roadmap_sync.parse_roadmap(rm_text, cfg)
            self.assertIn(12, parsed.entries_by_issue)
            self.assertEqual(parsed.unlinked_items, [])

            updated = roadmap_sync.update_roadmap_with_issues(
                rm_text,
                [
                    {
                        "number": 12,
                        "state": "OPEN",
                        "title": "Ship auth",
                        "labels": [{"name": "risk:low"}, {"name": "auto:in-progress"}],
                        "url": "https://github.com/example-owner/demo/issues/12",
                    }
                ],
                cfg,
            )
            self.assertIn("| [#12](https://github.com/example-owner/demo/issues/12) | OPEN | risk:low | Ship auth |", updated)
            self.assertNotIn("auto:in-progress", updated)

            callout = roadmap_sync.render_issue_callout(parsed.entries_by_issue[12], cfg)
            rm_start, rm_end, _, _ = roadmap_sync.markers_for_config(cfg)
            body = roadmap_sync.upsert_managed_block("User issue body", callout, rm_start, rm_end)
            self.assertIn("User issue body", body)
            self.assertIn(rm_start, body)

    def test_autofix_selection_frozen_hashes_and_diff_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "demo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "demo",
                        "repo": "example-owner/demo",
                        "allowed_authors": ["owner1"],
                        "high_risk_paths": ["configs/"],
                        "autofix": {"test_path_prefixes": ["tests/"], "max_non_test_loc": 50},
                    }
                ),
                encoding="utf-8",
            )
            (repo / "tests").mkdir()
            (repo / "tests/test_a.py").write_text("assert True\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            cfg = load_project_config(repo)
            issues = [
                {"number": 1, "state": "OPEN", "author": {"login": "stranger"}, "labels": [{"name": "auto:ready"}]},
                {"number": 2, "state": "OPEN", "author": {"login": "owner1"}, "labels": [{"name": "auto:ready"}, {"name": "risk:high"}]},
                {"number": 3, "state": "OPEN", "author": {"login": "owner1"}, "labels": [{"name": "auto:ready"}, {"name": "risk:low"}]},
            ]
            chosen = autofix_worker.select_eligible_issue(issues, cfg)
            assert chosen is not None
            self.assertEqual(chosen[0]["number"], 3)
            self.assertEqual(chosen[1], "fix")

            # Red-phase test hash freeze
            frozen = autofix_worker.hash_files(repo, ["tests/test_a.py"])
            autofix_worker.verify_frozen_hashes(repo, frozen)
            (repo / "tests/test_a.py").write_text("assert 1 == 1\n", encoding="utf-8")
            with self.assertRaises(autofix_worker.SafetyViolation):
                autofix_worker.verify_frozen_hashes(repo, frozen)

            # High-risk path tripwire
            (repo / "configs").mkdir()
            (repo / "configs/prod.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(autofix_worker.SafetyViolation):
                autofix_worker.validate_diff_guardrails(repo, cfg, base_ref="HEAD", phase="green")

            cmd = autofix_worker.build_agy_command(cfg, "red", "[Issue #3 | red] test")
            self.assertIn("--sandbox", cmd)
            self.assertIn("--project", cmd)
            self.assertIn("demo-worker", cmd)


if __name__ == "__main__":
    unittest.main()
