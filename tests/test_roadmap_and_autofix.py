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

    def test_roadmap_create_issues_infers_labels_dedupes_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "demo"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "demo", "repo": "example-owner/demo", "roadmap": {"marker_prefix": "demo"}}),
                encoding="utf-8",
            )
            (repo / "docs").mkdir()
            rm = repo / "docs/ROADMAP.md"
            rm.write_text(
                "# Roadmap\n\n## M1\n\n"
                "1. **Existing item**: already on GitHub\n"
                "2. **Schema migration**: update schema (risk:high)\n"
                "3. **CLI helper**: add flag (type:feature) (risk:low)\n\n"
                "<!-- demo-issues-sync:start -->\n<!-- demo-issues-sync:end -->\n",
                encoding="utf-8",
            )

            created: list[list[str]] = []
            next_num = 20

            def fake_runner(cmd, check=False, capture_output=True, text=True):
                nonlocal next_num
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["issue", "list"]:
                    return subprocess.CompletedProcess(
                        cmd_list,
                        0,
                        json.dumps([{"number": 5, "title": "Existing item", "state": "OPEN", "labels": [], "url": "https://github.com/example-owner/demo/issues/5", "body": ""}]),
                        "",
                    )
                if cmd_list[1:3] == ["issue", "create"]:
                    created.append(cmd_list)
                    url = f"https://github.com/example-owner/demo/issues/{next_num}\n"
                    next_num += 1
                    return subprocess.CompletedProcess(cmd_list, 0, url, "")
                return subprocess.CompletedProcess(cmd_list, 0, "", "")

            dry = roadmap_sync.create_issues_from_roadmap(repo, apply=False, gh_bin="gh", runner=fake_runner)
            self.assertEqual(len(dry["planned"]), 2)
            self.assertEqual(len(dry["linked_existing"]), 1)
            self.assertEqual(created, [])

            res = roadmap_sync.create_issues_from_roadmap(repo, apply=True, gh_bin="gh", runner=fake_runner)
            self.assertEqual(res["created_issues"], [20, 21])
            self.assertEqual(res["linked_existing"], [5])
            # risk:high defaults to auto:design
            self.assertIn("auto:design", created[0])
            self.assertIn("risk:high", created[0])
            # risk:low + type:feature gets auto:ready + type:feature
            self.assertIn("auto:ready", created[1])
            self.assertIn("type:feature", created[1])
            updated_rm = rm.read_text(encoding="utf-8")
            self.assertIn("[#5](https://github.com/example-owner/demo/issues/5)", updated_rm)
            self.assertIn("[#20](https://github.com/example-owner/demo/issues/20)", updated_rm)
            self.assertIn("[#21](https://github.com/example-owner/demo/issues/21)", updated_rm)

            # Secret in roadmap item must fail closed
            rm.write_text(
                "# Roadmap\n\n## M2\n\n"
                "1. **Leak**: token " + ("gh" + "p_" + "B" * 24) + "\n\n"
                "<!-- demo-issues-sync:start -->\n<!-- demo-issues-sync:end -->\n",
                encoding="utf-8",
            )
            with self.assertRaises(roadmap_sync.SafetyViolation):
                roadmap_sync.create_issues_from_roadmap(repo, apply=False, gh_bin="gh", runner=fake_runner)

    def test_roadmap_infer_issue_labels_combined_and_separate_tags(self) -> None:
        self.assertEqual(
            roadmap_sync._infer_issue_labels("1. **A**: desc (risk:high, type:feature)", "auto:ready"),
            ["auto:design", "risk:high", "type:feature"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("2. **B**: desc (type:feature; risk:low)", "auto:ready"),
            ["auto:ready", "type:feature", "risk:low"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("3. **C**: desc (risk:high) (type:feature)", "auto:ready"),
            ["auto:design", "risk:high", "type:feature"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("4. **D**: desc (risk:high, auto:ready, type:feature)", "auto:ready"),
            ["risk:high", "auto:ready", "type:feature"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("5. **E**: desc (risk:high, type:feature, risk:high)", "auto:ready"),
            ["auto:design", "risk:high", "type:feature"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("6. **F**: desc (risk:invalid, type:feature-extra)", "auto:ready"),
            ["auto:ready"],
        )
        self.assertEqual(
            roadmap_sync._infer_issue_labels("7. **G**: desc (type:feature; risk:medium)", "auto:design"),
            ["auto:design", "type:feature", "risk:medium"],
        )


if __name__ == "__main__":
    unittest.main()
