"""Tests for Design Reviewer, 1-Pass Technical Arbiter, Tier 3 Auto-Ship CI gate, and PR commands."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from dev_infra import autofix_worker, design_reviewer


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class AutonomyAndWorkflowsTests(unittest.TestCase):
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

    def _setup_repo(self, base: Path) -> Path:
        repo = base / "app"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        (repo / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": "app",
                    "repo": "example-owner/app",
                    "allowed_authors": ["owner1"],
                    "high_risk_paths": ["AGENTS.md", "configs/"],
                    "autofix": {
                        "reviewer_model": "flagship-reviewer",
                        "arbiter_model": "flagship-arbiter",
                    },
                }
            ),
            encoding="utf-8",
        )
        (repo / "docs").mkdir()
        (repo / "docs/PRD.md").write_text("# PRD\nKeep CLI zero-dep.\n", encoding="utf-8")
        (repo / "docs/DECISIONS.md").write_text("# Decisions\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo.resolve()

    def test_design_reviewer_blocks_high_risk_and_promotes_tier2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            # risk:high always escalates without even calling agy
            hi = design_reviewer.review_design(
                repo,
                {"number": 1, "title": "Auth overhaul", "labels": [{"name": "risk:high"}]},
                "design md",
            )
            self.assertEqual(hi["verdict"], "needs_human")
            self.assertEqual(hi["reason"], "risk_high_requires_owner")

            real_run = subprocess.run

            def fake_promote(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                if Path(cmd[0]).name == "agy":
                    self.assertIn("flagship-reviewer", cmd)
                    return _ok(json.dumps({"verdict": "promote", "summary": "aligned with PRD", "child_slices": []}), cmd)
                return real_run(cmd, cwd=cwd, check=check, capture_output=True, text=True)

            ok = design_reviewer.review_design(
                repo,
                {"number": 2, "title": "Add flag", "labels": [{"name": "risk:low"}]},
                "small design",
                runner=fake_promote,
            )
            self.assertEqual(ok["verdict"], "promote")

    def test_arbiter_resolutions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            real_run = subprocess.run

            def fake_arb(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                if Path(cmd[0]).name == "agy":
                    self.assertIn("flagship-arbiter", cmd)
                    return _ok(
                        json.dumps(
                            {
                                "resolution": "needs_human",
                                "directive": "",
                                "owner_question": "Should empty input raise or return []?",
                                "options": ["Raise ValueError", "Return []"],
                            }
                        ),
                        cmd,
                    )
                return real_run(cmd, cwd=cwd, check=check, capture_output=True, text=True)

            res = design_reviewer.run_arbiter(
                repo,
                pr_number=9,
                finding={"id": "F1", "summary": "empty input"},
                coder_dispute="PRD silent on empty input",
                runner=fake_arb,
            )
            self.assertEqual(res["resolution"], "needs_human")
            self.assertEqual(len(res["options"]), 2)

    def test_tier3_auto_ship_ci_gate_and_tamper_resistance(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = wf.read_text(encoding="utf-8")
        marker = (
            'TIER3_PR_JSON="$pr_json" TIER3_COMMENTS_JSON="$comments_json" '
            'HIGH_RISK_JSON="$HIGH_RISK_PATHS_JSON" TEST_PREFIXES_JSON="$TEST_PREFIXES_JSON" '
            "TIER3_MAX_LOC=\"$TIER3_MAX_LOC\" python3 - <<'PY'\n"
        )
        self.assertIn(marker, text)
        start = text.index(marker) + len(marker)
        end = text.index("\n          PY\n", start)
        snippet = textwrap.dedent(text[start:end])

        def eval_case(pr: dict, comments: list[dict], *, max_loc: int = 200) -> tuple[int, str]:
            env = {
                **os.environ,
                "REPO_FULL": "example-owner/app",
                "BASE_BRANCH": "main",
                "TIER3_PR_JSON": json.dumps(pr),
                "TIER3_COMMENTS_JSON": json.dumps(comments),
                "HIGH_RISK_JSON": json.dumps(["AGENTS.md", "configs/"]),
                "TEST_PREFIXES_JSON": json.dumps(["tests/"]),
                "TIER3_MAX_LOC": str(max_loc),
            }
            proc = subprocess.run([sys.executable, "-c", snippet], env=env, capture_output=True, text=True)
            return proc.returncode, (proc.stdout + proc.stderr).strip()

        def base_pr(**overrides) -> dict:
            pr = {
                "state": "OPEN",
                "baseRefName": "main",
                "headRefOid": "deadbeef1234",
                "headRepositoryOwner": {"login": "example-owner"},
                "headRepository": {"name": "app"},
                "labels": [{"name": "review:passed"}, {"name": "tier:3"}],
                "files": [
                    {"path": "src/a.py", "additions": 10, "deletions": 2},
                    {"path": "tests/test_a.py", "additions": 40, "deletions": 0},
                ],
            }
            pr.update(overrides)
            return pr

        good_comments = [{"body": "ok\n<!-- devkit-review-passed: sha=deadbeef1234 tier=3 round=1 -->"}]

        # Valid Tier 3 -> passes
        code, _ = eval_case(base_pr(), good_comments)
        self.assertEqual(code, 0)
        # Fork PR -> rejected
        self.assertNotEqual(eval_case(base_pr(headRepositoryOwner={"login": "evil"}), good_comments)[0], 0)
        # Missing/stale SHA marker -> rejected
        self.assertNotEqual(eval_case(base_pr(), [{"body": "<!-- devkit-review-passed: sha=oldsha tier=3 round=1 -->"}])[0], 0)
        # High-risk file touched -> rejected
        self.assertNotEqual(eval_case(base_pr(files=[{"path": "configs/x.json", "additions": 1, "deletions": 0}]), good_comments)[0], 0)
        # Non-test LOC over cap -> rejected
        self.assertNotEqual(eval_case(base_pr(files=[{"path": "src/big.py", "additions": 201, "deletions": 0}]), good_comments)[0], 0)
        # risk:high label present -> rejected
        self.assertNotEqual(eval_case(base_pr(labels=[{"name": "review:passed"}, {"name": "tier:3"}, {"name": "risk:high"}]), good_comments)[0], 0)
        # Missing review:passed label -> rejected
        self.assertNotEqual(eval_case(base_pr(labels=[{"name": "tier:3"}]), good_comments)[0], 0)
        # review:changes-requested label present -> rejected
        self.assertNotEqual(eval_case(base_pr(labels=[{"name": "review:passed"}, {"name": "tier:3"}, {"name": "review:changes-requested"}]), good_comments)[0], 0)

    def test_reusable_pr_commands_workflow_owner_gated(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-commands.yml"
        self.assertTrue(wf.is_file())
        text = wf.read_text(encoding="utf-8")
        self.assertIn("github.actor == inputs.allowed_actor", text)
        self.assertIn("/revise", text)
        self.assertIn("/approve-design", text)
        self.assertIn("review:changes-requested", text)
        self.assertIn("auto:ready", text)


if __name__ == "__main__":
    unittest.main()
