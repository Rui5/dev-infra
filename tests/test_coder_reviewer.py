"""Tests for specialized coder/reviewer workers, monotonic convergence, and dispatcher."""

from __future__ import annotations

from collections import namedtuple
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from dev_infra import auto_heal, autofix_worker, dispatcher, reviewer_worker
from dev_infra.config import load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class CoderReviewerDispatcherTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_ext = os.environ.get("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY")
        self._old_desk = os.environ.get("DEV_INFRA_DISABLE_DESKTOP_NOTIFY")
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"
        usage = namedtuple("usage", ["total", "used", "free"])(100 * 1024**3, 10 * 1024**3, 90 * 1024**3)
        for target, kwargs in (
            ("dev_infra.autofix_worker.shutil.disk_usage", {"return_value": usage}),
            ("dev_infra.autofix_worker._in_quiet_window", {"return_value": False}),
            ("dev_infra.reviewer_worker._in_quiet_window", {"return_value": False}),
        ):
            patcher = patch(target, **kwargs)
            patcher.start()
            self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        for key, old in (
            ("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY", self._old_ext),
            ("DEV_INFRA_DISABLE_DESKTOP_NOTIFY", self._old_desk),
        ):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def _setup_repo(self, base: Path) -> tuple[Path, Path]:
        origin = base / "origin.git"
        _git(base, "init", "-b", "main", "--bare", str(origin))
        repo = base / "app"
        _git(base, "clone", str(origin), str(repo))
        _git(repo, "checkout", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        (repo / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": "app",
                    "repo": "example-owner/app",
                    "allowed_authors": ["owner1"],
                    "paths": {
                        "worktree_root": str(base / "app-work"),
                        "data_root": str(base / "app-data"),
                    },
                    "high_risk_paths": ["AGENTS.md", "configs/"],
                    "verify": {
                        "tier0": ["python3", "-c", "print('ok')"],
                        "tier1": ["python3", "-B", "tests/test_mod.py"],
                    },
                    "autofix": {
                        "test_path_prefixes": ["tests/"],
                        "max_non_test_loc": 200,
                        "max_fix_retries": 1,
                        "max_review_rounds": 5,
                        "max_stall_rounds": 2,
                        "tier3_auto_ship": True,
                        "tier3_max_non_test_loc": 100,
                        "coder_model": "fast-coder",
                        "coder_effort": "medium",
                        "coder_step_up_model": "flagship-model",
                        "coder_step_up_effort": "high",
                        "reviewer_model": "flagship-reviewer",
                        "reviewer_effort": "high",
                        "arbiter_model": "flagship-arbiter",
                        "arbiter_effort": "high",
                    },
                }
            ),
            encoding="utf-8",
        )
        (repo / "src").mkdir()
        (repo / "src/mod.py").write_text("VALUE = 1\n", encoding="utf-8")
        (repo / "tests").mkdir()
        (repo / "tests/test_mod.py").write_text("assert True\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        _git(repo, "push", "-u", "origin", "main")
        return origin.resolve(), repo.resolve()

    def test_distinct_models_and_step_up_and_feature_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            self.assertEqual(cfg.autofix.coder_model, "fast-coder")
            self.assertEqual(cfg.autofix.reviewer_model, "flagship-reviewer")
            self.assertEqual(cfg.autofix.max_review_rounds, 5)
            self.assertEqual(cfg.autofix.max_stall_rounds, 2)

            cmd_red = autofix_worker.build_agy_command(cfg, "red", "prompt")
            cmd_green = autofix_worker.build_agy_command(cfg, "green", "prompt")
            cmd_ci = autofix_worker.build_agy_command(cfg, "ci_fix", "prompt")
            cmd_step = autofix_worker.build_agy_command(cfg, "green", "prompt", step_up=True)
            cmd_rev = autofix_worker.build_agy_command(cfg, "review", "prompt")
            cmd_arb = autofix_worker.build_agy_command(cfg, "arbiter", "prompt")
            cmd_des = autofix_worker.build_agy_command(cfg, "design", "prompt")
            cmd_des_rev = autofix_worker.build_agy_command(cfg, "design_review", "prompt")
            cmd_scout = autofix_worker.build_agy_command(cfg, "scout", "prompt")
            cmd_t1 = autofix_worker.build_agy_command(cfg, "tier1_safe_audit", "prompt")
            self.assertIn("fast-coder", cmd_green)
            self.assertIn("flagship-model", cmd_step)
            self.assertIn("flagship-reviewer", cmd_rev)
            self.assertIn("flagship-arbiter", cmd_arb)
            for write_cmd in (cmd_red, cmd_green, cmd_ci):
                self.assertIn("--sandbox", write_cmd)
                self.assertIn("--print-timeout", write_cmd)
                mode_idx = write_cmd.index("--mode")
                self.assertEqual(write_cmd[mode_idx + 1], "accept-edits")
                settings_idx = write_cmd.index("--settings")
                self.assertEqual(json.loads(write_cmd[settings_idx + 1])["toolPermission"], "proceed-in-sandbox")
            for ro_cmd in (cmd_rev, cmd_arb, cmd_des, cmd_des_rev, cmd_scout, cmd_t1):
                self.assertIn("--sandbox", ro_cmd)
                self.assertIn("--print-timeout", ro_cmd)
                self.assertNotIn("accept-edits", ro_cmd)

            with self.assertRaises(ValueError) as empty_ctx:
                autofix_worker._invoke_phase(
                    repo,
                    cfg,
                    "red",
                    "prompt",
                    runner=lambda *a, **kw: subprocess.CompletedProcess(
                        a[0], 0, "", "write_file permission auto-denied"
                    ),
                )
            self.assertIn("empty_agent_output in phase red", str(empty_ctx.exception))
            self.assertIn("write_file permission auto-denied", str(empty_ctx.exception))

            issues = [
                {
                    "number": 10,
                    "state": "OPEN",
                    "author": {"login": "owner1"},
                    "labels": [{"name": "auto:ready"}, {"name": "type:feature"}],
                }
            ]
            chosen = autofix_worker.select_eligible_issue(issues, cfg)
            assert chosen is not None
            self.assertEqual(chosen[0]["number"], 10)
            self.assertEqual(chosen[1], "feature")

    def test_classify_findings_and_monotonic_convergence_ratchet(self) -> None:
        blocking, non_blocking = reviewer_worker.classify_findings(
            [
                {"id": "X1", "category": "correctness_bug", "summary": "off by one"},
                {"id": "X2", "category": "style", "summary": "prefer shorter name"},
                {"id": "X3", "category": "security_privacy", "summary": "missing auth"},
                {"id": "X4", "category": "refactor_suggestion", "summary": "extract helper"},
            ]
        )
        self.assertEqual(len(blocking), 2)
        self.assertEqual(len(non_blocking), 2)

        # Round 1: full audit locks F1 and F2
        r1 = reviewer_worker.evaluate_review_round(
            {},
            {
                "findings": [
                    {"category": "correctness_bug", "summary": "bug 1", "verify": "check a"},
                    {"category": "missing_test", "summary": "need test", "verify": "check b"},
                    {"category": "naming", "summary": "rename var"},
                ]
            },
            head_sha="sha1",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(r1["action"], "request_changes")
        self.assertEqual(r1["state"]["round"], 1)
        self.assertEqual([f["id"] for f in r1["state"]["open_findings"]], ["F1", "F2"])

        # Same head_sha -> deduplicated
        dup = reviewer_worker.evaluate_review_round(r1["state"], {}, head_sha="sha1")
        self.assertEqual(dup["action"], "skip_unchanged_sha")

        # Round 2: F1 resolved, F2 still open, stray style critique ignored
        r2 = reviewer_worker.evaluate_review_round(
            r1["state"],
            {
                "checklist_updates": {"F1": "resolved", "F2": "still_open"},
                "new_regressions": [{"category": "style", "summary": "nit"}],
            },
            head_sha="sha2",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(r2["action"], "request_changes")
        self.assertEqual([f["id"] for f in r2["state"]["open_findings"]], ["F2"])
        self.assertEqual(r2["state"]["stall_rounds"], 0)

        # Round 3: progress stalls (still 1 open) -> stall_rounds = 1 (still allowed)
        r3 = reviewer_worker.evaluate_review_round(
            r2["state"],
            {"checklist_updates": {"F2": "still_open"}},
            head_sha="sha3",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(r3["action"], "request_changes")
        self.assertEqual(r3["state"]["stall_rounds"], 1)

        # Round 4: 2nd consecutive non-improving round -> escalate early
        r4 = reviewer_worker.evaluate_review_round(
            r3["state"],
            {"checklist_updates": {"F2": "still_open"}},
            head_sha="sha4",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(r4["action"], "escalate")
        self.assertEqual(r4["reason"], "stalled_no_progress")

        # Oscillation check: same Fi reopened twice -> escalate
        osc_state = {
            "round": 2,
            "last_reviewed_sha": "s2",
            "open_findings": [],
            "resolved_history": ["F1"],
            "reopened_counts": {"F1": 1},
            "stall_rounds": 0,
            "last_open_count": 1,
        }
        osc = reviewer_worker.evaluate_review_round(
            osc_state,
            {"checklist_updates": {"F1": "still_open"}},
            head_sha="s3",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(osc["action"], "escalate")
        self.assertEqual(osc["reason"], "oscillation_reopened")

        # Clean convergence -> pass
        r_pass = reviewer_worker.evaluate_review_round(
            r2["state"],
            {"checklist_updates": {"F2": "resolved"}},
            head_sha="sha2b",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual(r_pass["action"], "pass")

        # State marker round-trip
        rendered = reviewer_worker.render_review_state(r2["state"])
        parsed = reviewer_worker.parse_review_state([{"body": f"notes\n\n{rendered}"}])
        self.assertEqual(parsed["round"], 2)
        self.assertEqual(parsed["open_findings"][0]["id"], "F2")

    def test_classify_pr_risk_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            self.assertEqual(reviewer_worker.classify_pr_risk_tier(["src/mod.py"], 10, [], cfg), 3)
            self.assertEqual(reviewer_worker.classify_pr_risk_tier(["src/mod.py"], 10, ["type:feature"], cfg), 2)
            self.assertEqual(reviewer_worker.classify_pr_risk_tier(["src/mod.py"], 10, ["type:feature", "risk:low"], cfg), 3)
            self.assertEqual(reviewer_worker.classify_pr_risk_tier(["configs/x.json"], 5, [], cfg), 1)
            self.assertEqual(reviewer_worker.classify_pr_risk_tier(["src/mod.py"], 250, [], cfg), 1)

    def test_run_once_applies_issue_labels_retries_green_and_opens_draft_pr(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            calls: list[list[str]] = []
            green_attempts = 0
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                nonlocal green_attempts
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok("[]", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 7,
                                        "title": "Add helper",
                                        "body": "Acceptance criteria: VALUE = 2",
                                        "author": {"login": "owner1"},
                                        "labels": [{"name": "auto:ready"}, {"name": "type:feature"}],
                                        "state": "OPEN",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "edit"]:
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "create"]:
                        return _ok("https://github.com/example-owner/app/pull/42\n", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        return _ok("", cmd_list)
                if head == "agy":
                    prompt = cmd_list[-1]
                    if "| red]" in prompt:
                        assert cwd is not None
                        (Path(cwd) / "tests/test_mod.py").write_text("import mod\nassert mod.VALUE == 2\n", encoding="utf-8")
                        return _ok(json.dumps({"status": "ok", "test_files": ["tests/test_mod.py"]}), cmd_list)
                    if "| green]" in prompt:
                        green_attempts += 1
                        assert cwd is not None
                        if green_attempts == 1:
                            # First attempt violates high-risk path and tampers with frozen test to verify retry cleanup
                            (Path(cwd) / "configs").mkdir(exist_ok=True)
                            (Path(cwd) / "configs/bad.json").write_text("{}\n", encoding="utf-8")
                            (Path(cwd) / "tests/test_mod.py").write_text("assert True\n", encoding="utf-8")
                            return _ok(json.dumps({"status": "ok", "summary": "bad attempt"}), cmd_list)
                        self.assertFalse((Path(cwd) / "configs/bad.json").exists())
                        self.assertIn("mod.VALUE == 2", (Path(cwd) / "tests/test_mod.py").read_text(encoding="utf-8"))
                        (Path(cwd) / "src/mod.py").write_text("VALUE = 2\n", encoding="utf-8")
                        return _ok(json.dumps({"status": "ok", "summary": "fixed VALUE"}), cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=capture_output, text=text, env=env, timeout=timeout)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res = autofix_worker.run_once(
                    repo,
                    split_review=True,
                    runner=fake_runner,
                )
            self.assertEqual(res["state"], "pr_opened")
            self.assertEqual(res["branch"], "coder/issue-7")
            self.assertEqual(green_attempts, 2)
            issue_edits = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["issue", "edit"]]
            self.assertTrue(any("--add-label" in c and "auto:in-progress" in c for c in issue_edits))
            self.assertTrue(any("--add-label" in c and "auto:pr-opened" in c for c in issue_edits))
            pr_creates = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["pr", "create"]]
            self.assertTrue(any("feat(#7): Add helper" in c for c in pr_creates))
            pr_edits = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["pr", "edit"]]
            self.assertTrue(any("review:needed" in c for c in pr_edits))

    def test_pr_revision_disputed_fast_fails_to_needs_human(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-5")
            (repo / "src/mod.py").write_text("VALUE = 5\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#5): wip")
            _git(repo, "push", "-u", "origin", "autofix/issue-5")
            _git(repo, "checkout", "main")

            calls: list[list[str]] = []
            real_run = subprocess.run
            state_comment = reviewer_worker.render_review_state(
                {
                    "round": 2,
                    "last_reviewed_sha": "abc",
                    "open_findings": [{"id": "F1", "category": "spec_mismatch", "summary": "unclear cap"}],
                    "resolved_history": [],
                    "reopened_counts": {},
                    "stall_rounds": 0,
                    "last_open_count": 1,
                }
            )

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 9,
                                        "title": "fix(#5): cap",
                                        "headRefName": "autofix/issue-5",
                                        "headRefOid": "abc",
                                        "labels": [{"name": "review:changes-requested"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [{"body": state_comment}]}), cmd_list)
                    if cmd_list[1:3] in (["pr", "edit"], ["pr", "comment"]):
                        return _ok("", cmd_list)
                if head == "agy":
                    self.assertIn("flagship-model", cmd_list)
                    return _ok(
                        json.dumps(
                            {
                                "status": "disputed",
                                "responses": [{"id": "F1", "resolution": "disputed", "detail": "spec unclear"}],
                                "summary": "need owner call",
                            }
                        ),
                        cmd_list,
                    )
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=capture_output, text=text, env=env, timeout=timeout)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res = autofix_worker.run_pr_revision(repo, runner=fake_runner)
            self.assertEqual(res["state"], "needs_human")
            pr_edits = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["pr", "edit"]]
            self.assertTrue(any("auto:needs-human" in c for c in pr_edits))

    def test_reviewer_worker_read_only_enforcement_and_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-8")
            (repo / "src/mod.py").write_text("VALUE = 8\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#8): update")
            head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-8")
            _git(repo, "checkout", "main")

            calls: list[list[str]] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 11,
                                        "title": "fix(#8): update",
                                        "headRefName": "autofix/issue-8",
                                        "headRefOid": head_sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/11",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}), cmd_list)
                    if cmd_list[1:3] in (["pr", "edit"], ["pr", "comment"]):
                        return _ok("", cmd_list)
                if head == "agy":
                    self.assertIn("flagship-reviewer", cmd_list)
                    return _ok(json.dumps({"findings": [], "summary": "clean"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=capture_output, text=text, env=env, timeout=timeout)

            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res = reviewer_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(res["state"], "review_passed")
            self.assertEqual(res["tier"], 3)
            pr_edits = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["pr", "edit"]]
            self.assertEqual(len(pr_edits), 2)
            self.assertIn("tier:3", pr_edits[0])
            self.assertNotIn("review:passed", pr_edits[0])
            self.assertIn("review:passed", pr_edits[1])
            comments = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["pr", "comment"]]
            self.assertTrue(any(f"sha={head_sha} tier=3" in " ".join(c) for c in comments))

    def test_reviewer_worker_tier2_auto_ship_and_labeling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["tier2_auto_ship"] = True
            cfg_data["autofix"]["tier3_auto_ship"] = True
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            _git(repo, "add", ".dev-infra.json")
            _git(repo, "commit", "-m", "chore: enable t2")
            _git(repo, "checkout", "-b", "coder/issue-12")
            (repo / "src/mod.py").write_text("VALUE = 12\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "feat(#12): update")
            head_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "coder/issue-12")
            _git(repo, "checkout", "main")

            pr_edits: list[list[str]] = []
            comments: list[str] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 12,
                                        "title": "feat(#12): update",
                                        "headRefName": "coder/issue-12",
                                        "headRefOid": head_sha,
                                        "labels": [{"name": "review:needed"}, {"name": "type:feature"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/12",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 25, "deletions": 2}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        pr_edits.append(cmd_list)
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append(" ".join(cmd_list))
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"findings": [], "summary": "clean"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res = reviewer_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(res["state"], "review_passed")
            self.assertEqual(res["tier"], 2)
            self.assertEqual(len(pr_edits), 2)
            self.assertIn("tier:2", pr_edits[0])
            self.assertIn("review:passed", pr_edits[1])
            self.assertTrue(any("eligible for Tier 2 auto-ship" in c for c in comments))

    def test_triage_untriaged_issues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["auto_triage_issues"] = True
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            cfg = load_project_config(repo)
            issues = [
                {"number": 1, "state": "OPEN", "author": {"login": "owner1"}, "body": "fix bug", "labels": []},
                {"number": 2, "state": "OPEN", "author": {"login": "owner1"}, "body": "auth", "labels": [{"name": "risk:high"}]},
                {"number": 3, "state": "OPEN", "author": {"login": "owner1"}, "body": "no ac yet", "labels": [{"name": "type:feature"}]},
                {"number": 4, "state": "OPEN", "author": {"login": "owner1"}, "body": "skip me", "labels": [{"name": "auto:skip"}]},
                {"number": 5, "state": "OPEN", "author": {"login": "stranger"}, "body": "untrusted", "labels": []},
            ]
            edits: list[list[str]] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                edits.append([str(c) for c in cmd])
                return _ok("", cmd)

            triaged = autofix_worker.triage_untriaged_issues(repo, issues, cfg, gh_bin="gh", runner=fake_runner)
            by_num = {t["issue"]: t["label"] for t in triaged}
            self.assertEqual(by_num, {1: "auto:ready", 2: "auto:design", 3: "auto:design"})
            self.assertEqual(len(edits), 3)

    def test_run_pr_self_heal_rebase_ci_fix_and_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-20")
            (repo / "src/mod.py").write_text("VALUE = 20\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#20): init")
            _git(repo, "push", "-u", "origin", "autofix/issue-20")
            _git(repo, "checkout", "main")
            (repo / "README.md").write_text("main change\n", encoding="utf-8")
            _git(repo, "add", "README.md")
            _git(repo, "commit", "-m", "docs: main")
            _git(repo, "push", "origin", "main")

            calls: list[list[str]] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "number": 20,
                                    "title": "fix(#20)",
                                    "headRefName": "autofix/issue-20",
                                    "headRefOid": "abc",
                                    "labels": [{"name": "review:passed"}, {"name": "tier:3"}],
                                    "author": {"login": "owner1"},
                                    "url": "https://github.com/example-owner/app/pull/20",
                                }
                            ),
                            cmd_list,
                        )
                    return _ok("", cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                if head == "agy":
                    assert cwd is not None
                    (Path(cwd) / "src/mod.py").write_text("VALUE = 21\n", encoding="utf-8")
                    return _ok(json.dumps({"status": "ok", "summary": "repaired CI"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                r1 = autofix_worker.run_pr_self_heal(repo, pr_number=20, mode="rebase", runner=fake_runner)
                self.assertEqual(r1["state"], "healed")
                r2 = autofix_worker.run_pr_self_heal(repo, pr_number=20, mode="ci_fix", ci_summary="test failed", runner=fake_runner)
                self.assertEqual(r2["state"], "healed")
                # Default max_ci_heal_attempts=2 -> 3rd attempt escalates to needs_human
                r3 = autofix_worker.run_pr_self_heal(repo, pr_number=20, mode="ci_fix", ci_summary="still failing", runner=fake_runner)
                self.assertEqual(r3["state"], "needs_human")
                self.assertEqual(r3["reason"], "heal_budget_exhausted")

    def test_dispatcher_priority_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            seen: list[str] = []

            def fake_gh_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {"number": 1, "headRefName": "autofix/1", "headRefOid": "sha1", "labels": [{"name": "review:needed"}]},
                                {"number": 2, "headRefName": "autofix/2", "headRefOid": "sha2", "labels": [{"name": "review:changes-requested"}]},
                            ]
                        ),
                        cmd_list,
                    )
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok(json.dumps([{"number": 3, "state": "OPEN", "author": {"login": "owner1"}, "labels": [{"name": "auto:ready"}]}]), cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                r1 = dispatcher.run_once(
                    repo,
                    runner=fake_gh_runner,
                    reviewer_fn=lambda *a, **kw: (seen.append("reviewer") or {"state": "review_passed"}),
                    revision_fn=lambda *a, **kw: (seen.append("revision") or {"state": "revision_pushed"}),
                    coder_fn=lambda *a, **kw: (seen.append("coder") or {"state": "pr_opened"}),
                )
            self.assertEqual(r1["dispatched"], "reviewer")
            self.assertEqual(seen, ["reviewer"])

    def test_dispatcher_full_priority_auto_merge_heal_roadmap_and_scout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"].update(
                {
                    "tier2_auto_ship": True,
                    "tier3_auto_ship": True,
                    "auto_promote_roadmap": True,
                    "auto_triage_issues": True,
                    "auto_heal_pr_ci": True,
                    "auto_merge_fallback": True,
                    "scout_enabled": True,
                }
            )
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            (repo / "docs").mkdir(exist_ok=True)
            rm_content = "# Roadmap\n\n## M1\n\n1. **Auto Slice**: build it (risk:low)\n\n<!-- app-issues-sync:start -->\n<!-- app-issues-sync:end -->\n"
            (repo / "docs/ROADMAP.md").write_text(rm_content, encoding="utf-8")

            # Priority 0: auto-merge fallback on review:passed tier:2 PR
            def fake_merge_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {
                                    "number": 30,
                                    "headRefName": "coder/30",
                                    "headRefOid": "deadbeef",
                                    "baseRefName": "main",
                                    "headRepositoryOwner": {"login": "example-owner"},
                                    "headRepository": {"name": "app"},
                                    "labels": [{"name": "review:passed"}, {"name": "tier:2"}],
                                    "mergeStateStatus": "CLEAN",
                                    "isDraft": False,
                                    "author": {"login": "owner1"},
                                }
                            ]
                        ),
                        cmd_list,
                    )
                if cmd_list[1:3] == ["pr", "view"]:
                    return _ok(
                        json.dumps(
                            {
                                "state": "OPEN",
                                "baseRefName": "main",
                                "headRefOid": "deadbeef",
                                "headRepositoryOwner": {"login": "example-owner"},
                                "headRepository": {"name": "app"},
                                "labels": [{"name": "review:passed"}, {"name": "tier:2"}],
                                "files": [{"path": "src/mod.py", "additions": 20, "deletions": 2}],
                                "comments": [{"author": {"login": "owner1"}, "body": "<!-- devkit-review-passed: sha=deadbeef tier=2 round=1 -->"}],
                                "isDraft": False,
                                "mergeStateStatus": "CLEAN",
                                "url": "https://github.com/example-owner/app/pull/30",
                            }
                        ),
                        cmd_list,
                    )
                if cmd_list[1] == "api" and "check-runs" in cmd_list[2]:
                    return _ok(json.dumps({"check_runs": [{"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "success"}]}), cmd_list)
                if cmd_list[1:3] == ["pr", "merge"]:
                    return _ok("", cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                rm = dispatcher.run_once(repo, runner=fake_merge_gh, self_heal_fn=lambda *a, **kw: {"state": "healed"})
            self.assertEqual(rm["dispatched"], "auto_merge")
            self.assertTrue(rm["result"]["merged"])

            # Priority 2: CI failure self-heal on open bot PR
            def fake_ci_fail_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {
                                    "number": 31,
                                    "headRefName": "autofix/31",
                                    "headRefOid": "badsha",
                                    "labels": [],
                                    "mergeStateStatus": "CLEAN",
                                    "author": {"login": "owner1"},
                                }
                            ]
                        ),
                        cmd_list,
                    )
                if cmd_list[1] == "api" and "check-runs" in cmd_list[2]:
                    return _ok(json.dumps({"check_runs": [{"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "failure", "output": {"summary": "boom"}}]}), cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                rh = dispatcher.run_once(repo, runner=fake_ci_fail_gh, self_heal_fn=lambda *a, **kw: {"state": "healed", "mode": kw["mode"]})
            self.assertEqual(rh["dispatched"], "self_heal")
            self.assertEqual(rh["mode"], "ci_fix")

            # Priority 4 + 6: idle repo promotes roadmap without modifying ROADMAP.md on disk, then dispatches scout
            created_issue_cmds: list[list[str]] = []
            triaged_cmds: list[list[str]] = []

            def fake_idle_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["issue", "create"]:
                    created_issue_cmds.append(cmd_list)
                    return _ok("https://github.com/example-owner/app/issues/50\n", cmd_list)
                if cmd_list[1:3] == ["issue", "edit"]:
                    triaged_cmds.append(cmd_list)
                    return _ok("", cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                rs = dispatcher.run_once(repo, runner=fake_idle_gh, scout_fn=lambda *a, **kw: {"state": "filed", "created_issues": [51]})
            self.assertEqual(rs["dispatched"], "scout")
            self.assertEqual(len(created_issue_cmds), 1)
            # Primary checkout docs/ROADMAP.md must stay untouched (write_roadmap=False)
            self.assertEqual((repo / "docs/ROADMAP.md").read_text(encoding="utf-8"), rm_content)

    def test_resolve_agy_bin_and_strict_label_edits(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            fake_home = root / "home"
            local_agy = fake_home / ".local/bin/agy"
            local_agy.parent.mkdir(parents=True)
            local_agy.write_text("#!/bin/sh\n", encoding="utf-8")

            self.assertEqual(autofix_worker.resolve_agy_bin("/custom/agy"), "/custom/agy")
            with patch("dev_infra.autofix_worker.shutil.which", return_value="/usr/bin/agy"):
                self.assertEqual(autofix_worker.resolve_agy_bin("agy"), "/usr/bin/agy")
            with patch("dev_infra.autofix_worker.shutil.which", return_value=None), patch("dev_infra.autofix_worker.Path.home", return_value=fake_home):
                self.assertEqual(autofix_worker.resolve_agy_bin("agy"), str(local_agy))
                _, repo = self._setup_repo(root)
                cfg = load_project_config(repo)
                cmd = autofix_worker.build_agy_command(cfg, "green", "prompt")
                self.assertEqual(cmd[0], str(local_agy))

            empty_home = root / "empty-home"
            empty_home.mkdir()
            brew_agy = root / "brew-agy"
            brew_agy.write_text("#!/bin/sh\n", encoding="utf-8")
            real_path = Path

            class _FakePath:
                @staticmethod
                def home() -> Path:
                    return empty_home

                def __new__(cls, val):
                    if str(val) == "/opt/homebrew/bin/agy":
                        return brew_agy
                    return real_path(val)

            with (
                patch("dev_infra.autofix_worker.shutil.which", return_value=None),
                patch("dev_infra.autofix_worker.Path", _FakePath),
            ):
                self.assertEqual(autofix_worker.resolve_agy_bin("agy"), str(brew_agy))

            brew_agy.unlink()
            with (
                patch("dev_infra.autofix_worker.shutil.which", return_value=None),
                patch("dev_infra.autofix_worker.Path", _FakePath),
            ):
                self.assertEqual(autofix_worker.resolve_agy_bin("agy"), "agy")

            called: list[list[str]] = []

            def fail_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                called.append([str(c) for c in cmd])
                return subprocess.CompletedProcess(cmd, 1, "", "boom")

            # Empty add+remove is a no-op
            autofix_worker._edit_issue_labels("gh", "o/r", 1, cwd=root, strict=True, runner=fail_runner)
            autofix_worker._edit_pr_labels("gh", "o/r", 1, cwd=root, strict=True, runner=fail_runner)
            self.assertEqual(called, [])

            # strict=True raises RuntimeError on non-zero exit
            with self.assertRaises(RuntimeError):
                autofix_worker._edit_issue_labels("gh", "o/r", 1, add=["auto:pr-opened"], cwd=root, strict=True, runner=fail_runner)
            with self.assertRaises(RuntimeError):
                autofix_worker._edit_pr_labels("gh", "o/r", 2, add=["review:passed"], cwd=root, strict=True, runner=fail_runner)

    def test_run_pr_revision_error_and_no_change_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["max_consecutive_failures"] = 2
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            _git(repo, "add", ".dev-infra.json")
            _git(repo, "commit", "-m", "chore: lower breaker")
            _git(repo, "checkout", "-b", "autofix/issue-33")
            (repo / "src/mod.py").write_text("VALUE = 33\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#33): init")
            _git(repo, "push", "-u", "origin", "autofix/issue-33")
            _git(repo, "checkout", "main")

            real_run = subprocess.run
            secret = "gh" + "p_" + "A" * 24

            for attempt_idx, mode in enumerate(("exception", "no_change"), start=1):
                pr_edits: list[list[str]] = []
                comments: list[str] = []
                notifs: list[dict] = []

                def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok(
                                json.dumps(
                                    [
                                        {
                                            "number": 33,
                                            "title": "fix(#33)",
                                            "headRefName": "autofix/issue-33",
                                            "headRefOid": "abc33",
                                            "labels": [{"name": "review:changes-requested"}],
                                            "author": {"login": "owner1"},
                                            "isDraft": True,
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(json.dumps({"comments": []}), cmd_list)
                        if cmd_list[1:3] == ["pr", "comment"]:
                            comments.append(cmd_list[-1])
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            pr_edits.append(cmd_list)
                            return _ok("", cmd_list)
                    if head == "agy":
                        if mode == "exception":
                            return subprocess.CompletedProcess(cmd_list, 1, "", f"fatal tok={secret}")
                        return _ok(json.dumps({"status": "ok", "responses": [], "summary": "noop"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                with (
                    patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                    patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
                ):
                    r1 = autofix_worker.run_pr_revision(repo, runner=fake_runner)

                self.assertEqual(r1["state"], "deferred_retry")
                self.assertEqual(r1["attempt"], 1)
                self.assertEqual(r1["max_attempts"], 2)
                self.assertEqual(pr_edits, [])
                self.assertEqual(comments, [])
                self.assertEqual(notifs, [])
                if mode == "exception":
                    self.assertNotIn(secret, r1["error"])
                    self.assertIn("omitted by commit-safety", r1["error"])
                cfg = load_project_config(repo)
                st1 = autofix_worker._read_state(autofix_worker.state_paths(cfg)[1])
                self.assertEqual(st1["consecutive_failures"], attempt_idx - 1)

                with (
                    patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                    patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
                ):
                    res = autofix_worker.run_pr_revision(repo, runner=fake_runner)

                self.assertEqual(res["state"], "failed")
                self.assertTrue(any("auto:needs-human" in c and "review:changes-requested" in c for c in pr_edits))
                self.assertEqual(len(notifs), 1)
                self.assertEqual(notifs[0]["severity"], "action")
                if mode == "exception":
                    self.assertNotIn(secret, comments[0])
                    self.assertIn("omitted by commit-safety", comments[0])
                    self.assertFalse(res["paused"])
                else:
                    self.assertIn("revision_no_changes", res["error"])
                    self.assertTrue(res["paused"])
                st = autofix_worker._read_state(autofix_worker.state_paths(cfg)[1])
                self.assertEqual(st["consecutive_failures"], attempt_idx)

            # SafetyViolation in run_pr_revision escalates immediately on attempt 1
            sv_edits: list[list[str]] = []
            sv_notifs: list[dict] = []

            def sv_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 34,
                                        "title": "fix(#34)",
                                        "headRefName": "autofix/issue-33",
                                        "headRefOid": "abc34",
                                        "labels": [{"name": "review:changes-requested"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": []}), cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        sv_edits.append(cmd_list)
                        return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=autofix_worker.SafetyViolation("guardrail_hit")),
                patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: sv_notifs.append({"msg": a[0], **kw})),
            ):
                sv_res = autofix_worker.run_pr_revision(repo, runner=sv_runner)
            self.assertEqual(sv_res["state"], "failed")
            self.assertTrue(any("auto:needs-human" in c for c in sv_edits))
            self.assertEqual(len(sv_notifs), 1)

    def test_run_once_retries_non_safety_failure_before_notifying(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            real_run = subprocess.run
            issue_edits: list[list[str]] = []
            notifs: list[dict] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok("[]", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 91,
                                        "title": "Flaky red phase",
                                        "body": "repro",
                                        "author": {"login": "owner1"},
                                        "labels": [{"name": "auto:ready"}],
                                        "state": "OPEN",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "edit"]:
                        issue_edits.append(cmd_list)
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok("{not valid json", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                r1 = autofix_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(r1["state"], "deferred_retry")
            self.assertEqual(r1["attempt"], 1)
            self.assertEqual(r1["max_attempts"], 2)
            self.assertEqual(notifs, [])
            self.assertFalse(any("auto:needs-human" in c for c in issue_edits))
            self.assertTrue(any("--remove-label" in c and "auto:in-progress" in c for c in issue_edits))

            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                r2 = autofix_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(r2["state"], "failed")
            self.assertTrue(any("auto:needs-human" in c for c in issue_edits))
            self.assertEqual(len(notifs), 1)
            self.assertEqual(notifs[0]["severity"], "action")

            # SafetyViolation escalates immediately on attempt 1
            sv_edits: list[list[str]] = []
            sv_notifs: list[dict] = []

            def sv_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok("[]", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 92,
                                        "title": "Unsafe red",
                                        "body": "repro",
                                        "author": {"login": "owner1"},
                                        "labels": [{"name": "auto:ready"}],
                                        "state": "OPEN",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "edit"]:
                        sv_edits.append(cmd_list)
                        return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=autofix_worker.SafetyViolation("unsafe_red")),
                patch("dev_infra.autofix_worker.send_ops_notification", side_effect=lambda *a, **kw: sv_notifs.append({"msg": a[0], **kw})),
            ):
                r_sv = autofix_worker.run_once(repo, runner=sv_runner)
            self.assertEqual(r_sv["state"], "failed")
            self.assertTrue(any("auto:needs-human" in c for c in sv_edits))
            self.assertEqual(len(sv_notifs), 1)
            self.assertEqual(sv_notifs[0]["severity"], "action")

    def test_main_ci_self_heal_retries_before_incident_and_dispatcher_skips_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["auto_heal_main_ci"] = True
            cfg_data["autofix"]["max_ci_heal_attempts"] = 2
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            (repo / "src/dev_infra").mkdir(parents=True)
            (repo / "src/dev_infra/tier1_safety.py").write_text("SAFE = True\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: setup main ci retry fixture")
            _git(repo, "push", "origin", "main")
            cur_main = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            real_run = subprocess.run
            incidents_created: list[list[str]] = []
            notifs: list[dict] = []

            def make_runner(agy_effect):
                def _run(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["issue", "list"]:
                            return _ok("[]", cmd_list)
                        if cmd_list[1:3] == ["issue", "create"]:
                            incidents_created.append(cmd_list)
                            return _ok("https://github.com/example-owner/app/issues/201\n", cmd_list)
                        return _ok("", cmd_list)
                    if head == "agy":
                        agy_effect(Path(cwd))
                        return _ok(json.dumps({"status": "ok", "summary": "attempt"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _run

            # Attempt 1 non-SafetyViolation -> deferred_retry, no incident, no Telegram alert
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.incidents.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                r1 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="601",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: transient",
                    runner=make_runner(lambda _cwd: None),
                )
            self.assertEqual(r1["state"], "deferred_retry")
            self.assertFalse(r1["incident_filed"])
            self.assertTrue(r1["retrying"])
            self.assertEqual(incidents_created, [])
            self.assertEqual(notifs, [])

            # Dispatcher skips fallback incident filing while retrying=True
            fallback_called: list[bool] = []

            def disp_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["run", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {
                                    "databaseId": 601,
                                    "workflowName": "CI",
                                    "event": "push",
                                    "headSha": cur_main,
                                    "status": "completed",
                                    "conclusion": "failure",
                                    "headBranch": "main",
                                    "url": "https://github.com/example-owner/app/actions/runs/601",
                                }
                            ]
                        ),
                        cmd_list,
                    )
                if cmd_list[1:3] == ["run", "view"]:
                    return _ok("FAIL: transient\n", cmd_list)
                if cmd_list[:2] == ["git", "rev-parse"]:
                    return _ok(cur_main + "\n", cmd_list)
                return _ok("", cmd_list)

            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.dispatcher.incidents.file_incident_issue", side_effect=lambda *a, **kw: fallback_called.append(True)),
            ):
                disp_res = dispatcher.run_once(
                    repo,
                    runner=disp_runner,
                    main_heal_fn=lambda *a, **kw: {"state": "deferred_retry", "incident_filed": False, "retrying": True},
                )
            self.assertEqual(disp_res["dispatched"], "main_ci_heal")
            self.assertEqual(fallback_called, [])

            # Attempt 2 non-SafetyViolation -> heal_failed + incident filed
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.incidents.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                r2 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="602",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: still broken",
                    runner=make_runner(lambda _cwd: None),
                )
            self.assertEqual(r2["state"], "heal_failed")
            self.assertTrue(r2["incident_filed"])
            self.assertEqual(len(incidents_created), 1)
            self.assertEqual(len(notifs), 1)

            # Fresh failing_sha hitting SafetyViolation escalates immediately on attempt 1
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.incidents.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                r_sv = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="603",
                    workflow_name="CI",
                    failing_sha="deadbeef" * 5,
                    ci_summary="FAIL: guarded",
                    runner=make_runner(
                        lambda cwd: (cwd / "src/dev_infra/tier1_safety.py").write_text("SAFE = False\n", encoding="utf-8")
                    ),
                )
            self.assertEqual(r_sv["state"], "heal_failed")
            self.assertTrue(r_sv["incident_filed"])
            self.assertEqual(len(incidents_created), 2)
            self.assertEqual(len(notifs), 2)

    def test_reviewer_worker_exception_escalates_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-44")
            (repo / "src/mod.py").write_text("VALUE = 44\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#44)")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-44")
            _git(repo, "checkout", "main")

            pr_edits: list[list[str]] = []
            comments: list[str] = []
            notifs: list[dict] = []
            secret = "gh" + "p_" + "R" * 24
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 44,
                                        "title": "fix(#44)",
                                        "headRefName": "autofix/issue-44",
                                        "headRefOid": sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        pr_edits.append(cmd_list)
                        return _ok("", cmd_list)
                if head == "agy":
                    return subprocess.CompletedProcess(cmd_list, 1, "", f"crash tok={secret}")
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                first = reviewer_worker.run_once(repo, runner=fake_runner)
                self.assertEqual(first["state"], "deferred_retry")
                self.assertNotIn(secret, first.get("error", ""))
                self.assertEqual(comments, [])
                self.assertEqual(pr_edits, [])
                self.assertEqual(notifs, [])
                res = reviewer_worker.run_once(repo, runner=fake_runner)

            self.assertEqual(res["state"], "failed")
            self.assertTrue(any("auto:needs-human" in c and "review:needed" in c for c in pr_edits))
            self.assertNotIn(secret, comments[0])
            self.assertEqual(notifs[0]["severity"], "action")
            self.assertEqual(reviewer_worker.read_status(load_project_config(repo))["state"], "failed")

    def test_owner_revise_instructions_and_fresh_rereview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-55")
            (repo / "src/mod.py").write_text("VALUE = 55\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#55)")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-55")
            _git(repo, "checkout", "main")

            marker = reviewer_worker.render_review_state(
                {
                    "round": 1,
                    "last_reviewed_sha": "oldsha",
                    "open_findings": [],
                    "resolved_history": ["F1"],
                    "reopened_counts": {},
                    "stall_rounds": 0,
                    "last_open_count": 0,
                }
            )
            comments_payload = [
                {"author": {"login": "owner1"}, "body": "/revise stale instruction before marker"},
                {"author": {"login": "owner1"}, "body": f"passed\n\n{marker}"},
                {"author": {"login": "stranger"}, "body": "/revise ignore untrusted"},
                {"author": {"login": "owner1"}, "body": "/revise handle empty list input"},
            ]
            seen_coder_prompts: list[str] = []
            posted_comments: list[str] = []
            real_run = subprocess.run

            def fake_cod_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 55,
                                        "title": "fix(#55)",
                                        "headRefName": "autofix/issue-55",
                                        "headRefOid": sha,
                                        "labels": [{"name": "review:changes-requested"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": comments_payload}), cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        posted_comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        return _ok("", cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                if head == "agy":
                    seen_coder_prompts.append(cmd_list[-1])
                    assert cwd is not None
                    (Path(cwd) / "src/mod.py").write_text("VALUE = 56\n", encoding="utf-8")
                    return _ok(json.dumps({"status": "ok", "responses": [], "summary": "handled empty list"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res_c = autofix_worker.run_pr_revision(repo, runner=fake_cod_runner)

            self.assertEqual(res_c["state"], "revision_pushed")
            self.assertIn("handle empty list input", seen_coder_prompts[0])
            self.assertNotIn("stale instruction", seen_coder_prompts[0])
            self.assertNotIn("ignore untrusted", seen_coder_prompts[0])
            reset_state = reviewer_worker.parse_review_state([{"body": posted_comments[0]}])
            self.assertEqual(reset_state["round"], 0)
            self.assertEqual(reset_state["owner_revise_context"], "handle empty list input")

            # Next reviewer run executes a fresh Round 1 audit including owner_revise_context
            seen_rev_prompts: list[str] = []

            def fake_rev_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 55,
                                        "title": "fix(#55)",
                                        "headRefName": "autofix/issue-55",
                                        "headRefOid": sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "comments": [{"body": posted_comments[0]}],
                                    "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}],
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] in (["pr", "comment"], ["pr", "edit"]):
                        return _ok("", cmd_list)
                if head == "agy":
                    seen_rev_prompts.append(cmd_list[-1])
                    return _ok(json.dumps({"findings": [], "summary": "verified"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_r = reviewer_worker.run_once(repo, runner=fake_rev_runner)
            self.assertEqual(res_r["state"], "review_passed")
            self.assertIn("round 1", seen_rev_prompts[0])
            self.assertIn("handle empty list input", seen_rev_prompts[0])

    def test_arbiter_coder_fix_budget_and_id_collision_avoidance(self) -> None:
        # New regression ID must not collide with resolved_history or reopened_counts
        state = {
            "round": 2,
            "last_reviewed_sha": "sha2",
            "open_findings": [{"id": "F2", "category": "correctness_bug", "summary": "open"}],
            "resolved_history": ["F1", "F4"],
            "reopened_counts": {"F3": 1},
            "stall_rounds": 0,
            "last_open_count": 1,
            "arbiter_extended": True,
        }
        r3 = reviewer_worker.evaluate_review_round(
            state,
            {
                "checklist_updates": {"F2": "still_open"},
                "new_regressions": [{"category": "regression", "summary": "new bug"}],
            },
            head_sha="sha3",
            max_rounds=5,
            max_stall_rounds=2,
        )
        self.assertEqual([f["id"] for f in r3["state"]["open_findings"]], ["F2", "F5"])
        self.assertTrue(r3["state"]["arbiter_extended"])

        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-66")
            (repo / "src/mod.py").write_text("VALUE = 66\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#66)")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-66")
            _git(repo, "checkout", "main")

            real_run = subprocess.run

            def run_arb_case(already_extended: bool) -> tuple[dict, list[str], list[list[str]]]:
                comments: list[str] = []
                edits: list[list[str]] = []
                prev = reviewer_worker.render_review_state(
                    {
                        "round": 4,
                        "last_reviewed_sha": "oldsha",
                        "open_findings": [{"id": "F1", "category": "correctness_bug", "summary": "bug"}],
                        "resolved_history": [],
                        "reopened_counts": {},
                        "stall_rounds": 1,
                        "last_open_count": 1,
                        **({"arbiter_extended": True} if already_extended else {}),
                    }
                )

                def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok(
                                json.dumps(
                                    [
                                        {
                                            "number": 66,
                                            "title": "fix(#66)",
                                            "headRefName": "autofix/issue-66",
                                            "headRefOid": sha,
                                            "labels": [{"name": "review:needed"}],
                                            "author": {"login": "owner1"},
                                            "isDraft": True,
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(
                                json.dumps(
                                    {
                                        "comments": [{"body": prev}],
                                        "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}],
                                    }
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "comment"]:
                            comments.append(cmd_list[-1])
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            edits.append(cmd_list)
                            return _ok("", cmd_list)
                    if head == "agy":
                        return _ok(json.dumps({"checklist_updates": {"F1": "still_open"}, "new_regressions": [], "summary": "still open"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                arb = lambda *a, **kw: {"resolution": "coder_fix", "directive": "fix edge case", "owner_question": "", "options": []}
                with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                    res = reviewer_worker.run_once(repo, arbiter_fn=arb, runner=fake_runner)
                return res, comments, edits

            r_ext, c_ext, e_ext = run_arb_case(already_extended=False)
            self.assertEqual(r_ext["state"], "arbiter_directed")
            directed_state = reviewer_worker.parse_review_state([{"body": c_ext[0]}])
            self.assertTrue(directed_state["arbiter_extended"])
            self.assertEqual(directed_state["stall_rounds"], 0)
            self.assertEqual(directed_state["round"], 4)
            self.assertTrue(any("review:changes-requested" in e for e in e_ext))

            r_esc, _, e_esc = run_arb_case(already_extended=True)
            self.assertEqual(r_esc["state"], "needs_human")
            self.assertEqual(r_esc["reason"], "arbiter_extension_exhausted")
            self.assertTrue(any("auto:needs-human" in e for e in e_esc))

    def test_dispatcher_priority1_skips_ineligible_review_needed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            seen: list[str] = []

            def fake_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {"number": 1, "headRefName": "external/1", "headRefOid": "s1", "author": {"login": "stranger"}, "labels": [{"name": "review:needed"}]},
                                {"number": 2, "headRefName": "autofix/2", "headRefOid": "s2", "author": {"login": "owner1"}, "labels": [{"name": "review:needed"}, {"name": "auto:needs-human"}]},
                                {"number": 3, "headRefName": "autofix/3", "headRefOid": "s3", "author": {"login": "owner1"}, "labels": [{"name": "review:changes-requested"}]},
                            ]
                        ),
                        cmd_list,
                    )
                return _ok("[]", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                res = dispatcher.run_once(
                    repo,
                    runner=fake_gh,
                    reviewer_fn=lambda *a, **kw: (seen.append("reviewer") or {"state": "review_passed"}),
                    revision_fn=lambda *a, **kw: (seen.append("revision") or {"state": "revision_pushed"}),
                )
            self.assertEqual(res["dispatched"], "revision")
            self.assertEqual(res["pr"], 3)
            self.assertEqual(seen, ["revision"])

    def test_tdd_red_guardrails_and_design_rejection_comment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["max_consecutive_failures"] = 10
            cfg_data["autofix"]["design_auto_promote"] = True
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            _git(repo, "add", ".dev-infra.json")
            _git(repo, "commit", "-m", "chore: config")
            _git(repo, "push", "origin", "main")
            real_run = subprocess.run

            def run_red_case(red_action) -> dict:
                def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok("[]", cmd_list)
                        if cmd_list[1:3] == ["issue", "list"]:
                            return _ok(
                                json.dumps(
                                    [
                                        {
                                            "number": 77,
                                            "title": "Fix mod",
                                            "body": "VALUE = 2",
                                            "author": {"login": "owner1"},
                                            "labels": [{"name": "auto:ready"}],
                                            "state": "OPEN",
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] in (["issue", "edit"], ["issue", "comment"]):
                            return _ok("", cmd_list)
                    if head == "agy":
                        return _ok(json.dumps(red_action(Path(cwd))), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                    return autofix_worker.run_once(repo, runner=fake_runner)

            # Empty red diff rejected
            r_empty = run_red_case(lambda cwd: {"status": "ok", "test_files": []})
            self.assertEqual(r_empty["state"], "failed")
            self.assertIn("red_no_tests_written", r_empty["error"])

            # Non-test path listed in red_out.test_files rejected
            def non_test_red(cwd: Path) -> dict:
                (cwd / "tests/test_mod.py").write_text("import mod\nassert mod.VALUE == 2\n", encoding="utf-8")
                return {"status": "ok", "test_files": ["tests/test_mod.py", "src/mod.py"]}

            r_bad_path = run_red_case(non_test_red)
            self.assertEqual(r_bad_path["state"], "failed")
            self.assertIn("red_modified_non_test_paths", r_bad_path["error"])

            # Passing red test rejected
            def passing_red(cwd: Path) -> dict:
                (cwd / "tests/test_mod.py").write_text("assert True  # noop\n", encoding="utf-8")
                return {"status": "ok", "test_files": ["tests/test_mod.py"]}

            r_pass = run_red_case(passing_red)
            self.assertEqual(r_pass["state"], "failed")
            self.assertIn("red_tests_must_fail_before_green", r_pass["error"])

            # Design rejection posts sanitized reason/summary comment
            design_comments: list[str] = []
            secret = "gh" + "p_" + "D" * 24

            def fake_design_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok("[]", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 88,
                                        "title": "Design auth",
                                        "body": "spec",
                                        "author": {"login": "owner1"},
                                        "labels": [{"name": "auto:design"}],
                                        "state": "OPEN",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "comment"]:
                        design_comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["issue", "edit"]:
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"status": "ok", "title": "Plan", "markdown": "# Plan\nDetails"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            dr_reject = lambda *a, **kw: {"verdict": "needs_human", "reason": "touches_auth", "summary": f"needs review tok={secret}", "child_slices": []}
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                r_des = autofix_worker.run_once(repo, design_only=True, design_reviewer_fn=dr_reject, runner=fake_design_runner)
            self.assertEqual(r_des["state"], "design_posted")
            self.assertEqual(len(design_comments), 2)
            self.assertIn("touches_auth", design_comments[1])
            self.assertNotIn(secret, design_comments[1])

    def test_auto_heal_v2_pr_checks_conflict_merge_reship_and_main_ci(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_data = json.loads((repo / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_data["autofix"]["auto_heal_main_ci"] = True
            cfg_data["autofix"]["auto_reship_safe_heals"] = True
            cfg_data["autofix"]["max_ci_heal_attempts"] = 2
            (repo / ".dev-infra.json").write_text(json.dumps(cfg_data), encoding="utf-8")
            (repo / "src/dev_infra").mkdir(parents=True)
            (repo / "src/dev_infra/tier1_safety.py").write_text("SAFE = True\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: setup auto-heal v2 fixtures")
            _git(repo, "push", "origin", "main")
            main_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            # 1) Sibling check failure + scrubbed log excerpt via dispatcher._inspect_pr_checks
            secret = "gh" + "p_" + "Z" * 24

            def sibling_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1] == "api" and "check-runs" in cmd_list[2]:
                    return _ok(
                        json.dumps(
                            {
                                "check_runs": [
                                    {"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "success"},
                                    {
                                        "id": 2,
                                        "name": "lint",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "details_url": "https://github.com/example-owner/app/actions/runs/901",
                                        "output": {"title": "lint", "summary": "Process completed with exit code 1"},
                                    },
                                ]
                            }
                        ),
                        cmd_list,
                    )
                if cmd_list[1:3] == ["run", "view"]:
                    return _ok(f"FAIL: lint_check\ntok={secret}\n", cmd_list)
                return _ok("", cmd_list)

            chk_state, chk_detail = dispatcher._inspect_pr_checks(
                "gh", "example-owner/app", main_sha, "tier0-ci", repo, sibling_runner, cfg=load_project_config(repo)
            )
            self.assertEqual(chk_state, "FAILURE")
            self.assertNotIn(secret, chk_detail)
            self.assertIn("omitted by commit-safety", chk_detail)

            # 2) Priority 2.5 main-CI heal dispatch + fetch + fallback to incident issue
            seen_cmds: list[list[str]] = []

            def main_ci_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                seen_cmds.append(cmd_list)
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["run", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {
                                    "databaseId": 555,
                                    "workflowName": "Tier 0 CI",
                                    "event": "push",
                                    "headSha": main_sha,
                                    "status": "completed",
                                    "conclusion": "failure",
                                    "url": "https://github.com/example-owner/app/actions/runs/555",
                                }
                            ]
                        ),
                        cmd_list,
                    )
                if cmd_list[1:3] == ["run", "view"]:
                    return _ok("FAIL: test_broken\nAssertionError: 1 != 2\n", cmd_list)
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["issue", "create"]:
                    return _ok("https://github.com/example-owner/app/issues/99\n", cmd_list)
                if cmd_list[:2] == ["git", "rev-parse"]:
                    return _ok(main_sha + "\n", cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                res_main = dispatcher.run_once(
                    repo,
                    runner=main_ci_runner,
                    main_heal_fn=lambda *a, **kw: {"state": "pr_opened", "pr": 88, "run_id": kw["run_id"]},
                )
            self.assertEqual(res_main["dispatched"], "main_ci_heal")
            self.assertEqual(res_main["result"]["pr"], 88)
            self.assertTrue(any(c[:3] == ["git", "fetch", "origin"] for c in seen_cmds))

            # Fallback to incident when main_heal_fn is None
            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                res_inc = dispatcher.run_once(repo, runner=main_ci_runner, main_heal_fn=None)
            self.assertEqual(res_inc["dispatched"], "main_ci_heal")
            self.assertEqual(res_inc["result"]["incident"]["issue_number"], 99)

            # 3) Conflict merge resolution + hermetic env + reship gating + protected conflict abort
            _git(repo, "checkout", "-b", "autofix/issue-70")
            (repo / "src/mod.py").write_text("VALUE = 70\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#70): branch value")
            _git(repo, "push", "-u", "origin", "autofix/issue-70")
            _git(repo, "checkout", "main")
            (repo / "src/mod.py").write_text("VALUE = 71\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix: main value")
            _git(repo, "push", "origin", "main")

            real_run = subprocess.run
            verify_envs: list[dict[str, str]] = []
            pr_comments: list[str] = []
            conflict_label_edits: list[list[str]] = []

            def conflict_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "number": 70,
                                    "title": "fix(#70)",
                                    "headRefName": "autofix/issue-70",
                                    "headRefOid": "abc70",
                                    "labels": [{"name": "review:passed"}, {"name": "tier:1-safe"}, {"name": "tier:3"}],
                                    "author": {"login": "owner1"},
                                    "url": "https://github.com/example-owner/app/pull/70",
                                    "comments": [{"author": {"login": "owner1"}, "body": "/ship"}],
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "edit"]:
                        conflict_label_edits.append(cmd_list)
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        pr_comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                if head == "python3" and cmd_list[-1] == "tests/test_mod.py":
                    if env is not None:
                        verify_envs.append(dict(env))
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env)
                if head == "agy":
                    assert cwd is not None
                    self.assertIn("src/mod.py", cmd_list[-1])
                    self.assertIn("<<<<<<<", (Path(cwd) / "src/mod.py").read_text(encoding="utf-8"))
                    (Path(cwd) / "src/mod.py").write_text("VALUE = 72\n", encoding="utf-8")
                    return _ok(json.dumps({"status": "ok", "summary": "resolved conflict"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                rc = autofix_worker.run_pr_self_heal(repo, pr_number=70, mode="rebase", runner=conflict_runner)
            self.assertEqual(rc["state"], "healed")
            self.assertFalse(rc["clean_rebase"])
            # Conflict merge is NOT clean_rebase -> must NOT auto-reship
            self.assertFalse(rc["reshipped"])
            self.assertEqual(rc["reship_reason"], "rebase_not_clean")
            self.assertTrue(
                any("tier:1-safe" in " ".join(e) and "--remove-label" in e for e in conflict_label_edits),
                msg=f"expected tier:1-safe removal in {conflict_label_edits}",
            )
            self.assertTrue(verify_envs)
            self.assertEqual(verify_envs[0].get("GIT_CONFIG_NOSYSTEM"), "1")
            self.assertEqual(verify_envs[0].get("GIT_CONFIG_VALUE_0"), "true")

            # Protected conflict file (never_auto_ship_paths) aborts merge and escalates to needs_human
            _git(repo, "checkout", "-b", "autofix/issue-72")
            (repo / "src/dev_infra/tier1_safety.py").write_text("SAFE = 'branch'\n", encoding="utf-8")
            _git(repo, "add", "src/dev_infra/tier1_safety.py")
            _git(repo, "commit", "-m", "chore: branch guard")
            _git(repo, "push", "-u", "origin", "autofix/issue-72")
            _git(repo, "checkout", "main")
            (repo / "src/dev_infra/tier1_safety.py").write_text("SAFE = 'main'\n", encoding="utf-8")
            _git(repo, "add", "src/dev_infra/tier1_safety.py")
            _git(repo, "commit", "-m", "chore: main guard")
            _git(repo, "push", "origin", "main")

            def prot_conflict_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh" and cmd_list[1:3] == ["pr", "view"]:
                    return _ok(
                        json.dumps(
                            {
                                "number": 72,
                                "title": "chore(#72)",
                                "headRefName": "autofix/issue-72",
                                "headRefOid": "abc72",
                                "labels": [{"name": "review:needed"}],
                                "author": {"login": "owner1"},
                                "url": "https://github.com/example-owner/app/pull/72",
                                "comments": [],
                            }
                        ),
                        cmd_list,
                    )
                if head == "gh":
                    return _ok("", cmd_list)
                if head == "agy":
                    raise AssertionError("agy must not run on protected conflict file")
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                rp = autofix_worker.run_pr_self_heal(repo, pr_number=72, mode="rebase", runner=prot_conflict_runner)
            self.assertEqual(rp["state"], "needs_human")
            self.assertEqual(rp["reason"], "protected_conflict_path")

            # 4) ci_fix no-change guard, never_auto_ship_paths block, and safe test-only reship
            _git(repo, "checkout", "-b", "autofix/issue-73")
            (repo / "src/mod.py").write_text("VALUE = 73\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#73): start")
            _git(repo, "push", "-u", "origin", "autofix/issue-73")
            _git(repo, "checkout", "main")

            def make_ci_runner(pr_num: int, agy_effect, *, ship_comment: bool = False):
                posted: list[str] = []

                def _run(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(
                                json.dumps(
                                    {
                                        "number": pr_num,
                                        "title": f"fix(#{pr_num})",
                                        "headRefName": "autofix/issue-73",
                                        "headRefOid": "abc73",
                                        "labels": [{"name": "review:passed"}, {"name": "tier:3"}],
                                        "author": {"login": "owner1"},
                                        "url": f"https://github.com/example-owner/app/pull/{pr_num}",
                                        "comments": (
                                            [{"author": {"login": "owner1"}, "body": "/ship"}]
                                            if ship_comment
                                            else []
                                        ),
                                    }
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "comment"]:
                            posted.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if head == "git" and "push" in cmd_list:
                        return _ok("", cmd_list)
                    if head == "agy":
                        agy_effect(Path(cwd))
                        return _ok(json.dumps({"status": "ok", "summary": "ci fix"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _run, posted

            no_chg_run, _ = make_ci_runner(731, lambda cwd: None)
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                rn = autofix_worker.run_pr_self_heal(repo, pr_number=731, mode="ci_fix", ci_summary="boom", runner=no_chg_run)
            self.assertEqual(rn["state"], "heal_failed")
            self.assertIn("ci_fix_no_changes_committed", rn["error"])

            guard_run, _ = make_ci_runner(
                732,
                lambda cwd: (cwd / "src/dev_infra/tier1_safety.py").write_text("SAFE = False\n", encoding="utf-8"),
                ship_comment=True,
            )
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                rg = autofix_worker.run_pr_self_heal(repo, pr_number=732, mode="ci_fix", ci_summary="boom", runner=guard_run)
            self.assertEqual(rg["state"], "heal_failed")
            self.assertIn("never_auto_ship_path_touched", rg["error"])

            safe_run, safe_posts = make_ci_runner(
                733,
                lambda cwd: (cwd / "tests/test_mod.py").write_text("assert True  # fixed\n", encoding="utf-8"),
                ship_comment=True,
            )
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                rs = autofix_worker.run_pr_self_heal(repo, pr_number=733, mode="ci_fix", ci_summary="boom", runner=safe_run)
            self.assertEqual(rs["state"], "healed")
            self.assertTrue(rs["reshipped"])
            self.assertGreaterEqual(len(safe_posts), 2)
            self.assertEqual(safe_posts[-1], "/ship")
            self.assertIn(rs["reship_reason"], safe_posts[-2])

            # 5) run_main_ci_self_heal: PR creation, failure incident fallback, budget exhaustion incident
            cur_main = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            pr_edits: list[list[str]] = []
            incidents_created: list[list[str]] = []

            def make_main_heal_runner(agy_effect):
                def _run(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "create"]:
                            return _ok("https://github.com/example-owner/app/pull/101\n", cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            pr_edits.append(cmd_list)
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["issue", "list"]:
                            return _ok("[]", cmd_list)
                        if cmd_list[1:3] == ["issue", "create"]:
                            incidents_created.append(cmd_list)
                            return _ok("https://github.com/example-owner/app/issues/102\n", cmd_list)
                        return _ok("", cmd_list)
                    if head == "git" and "push" in cmd_list:
                        return _ok("", cmd_list)
                    if head == "agy":
                        agy_effect(Path(cwd))
                        return _ok(json.dumps({"status": "ok", "summary": "repaired main CI"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _run

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                mh1 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="555",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: test_mod",
                    runner=make_main_heal_runner(
                        lambda cwd: (cwd / "tests/test_mod.py").write_text("assert True  # main fixed\n", encoding="utf-8")
                    ),
                )
            self.assertEqual(mh1["state"], "pr_opened")
            self.assertEqual(mh1["branch"], f"fix/ci-main-{cur_main[:7]}")
            self.assertEqual(mh1["pr"], 101)
            self.assertTrue(any("review:needed" in e for e in pr_edits))

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                mh2 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="556",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: guarded",
                    runner=make_main_heal_runner(
                        lambda cwd: (cwd / "src/dev_infra/tier1_safety.py").write_text("SAFE = False\n", encoding="utf-8")
                    ),
                )
            self.assertEqual(mh2["state"], "heal_failed")
            self.assertTrue(mh2["incident_filed"])
            self.assertEqual(len(incidents_created), 1)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                mh3 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="557",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: again",
                    runner=make_main_heal_runner(lambda cwd: None),
                )
            self.assertEqual(mh3["state"], "needs_human")
            self.assertEqual(mh3["reason"], "heal_budget_exhausted")
            self.assertTrue(mh3["incident_filed"])
            self.assertEqual(len(incidents_created), 2)

    def test_build_agy_command_adds_worktree_and_primary_git_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            _, repo = self._setup_repo(base)
            wt = base / "app-work/review-pr-42"
            wt.parent.mkdir(parents=True, exist_ok=True)
            _git(repo, "worktree", "add", "--detach", str(wt), "HEAD")
            cfg = load_project_config(repo)

            def _extract_add_dirs(cmd: list[str]) -> list[str]:
                return [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--add-dir" and i + 1 < len(cmd)]

            cmd = autofix_worker.build_agy_command(cfg, "review", "prompt", work_dir=wt)
            add_dirs = _extract_add_dirs(cmd)
            self.assertIn(str(wt.resolve()), add_dirs)
            self.assertIn(str((repo / ".git").resolve()), add_dirs)
            self.assertNotIn(str(repo.resolve()), add_dirs)
            self.assertIn("--sandbox", cmd)
            self.assertNotIn("accept-edits", cmd)
            settings = json.loads(cmd[cmd.index("--settings") + 1])
            self.assertFalse(settings["allowNonWorkspaceAccess"])

            seen_cmds: list[list[str]] = []

            def _fake_runner(argv, **kw):
                seen_cmds.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, '{"findings": [], "summary": "ok"}', "")

            out = autofix_worker._invoke_phase(wt, cfg, "review", "prompt", runner=_fake_runner)
            self.assertEqual(out["summary"], "ok")
            invoked_dirs = _extract_add_dirs(seen_cmds[0])
            self.assertIn(str(wt.resolve()), invoked_dirs)
            self.assertIn(str((repo / ".git").resolve()), invoked_dirs)
            self.assertNotIn(str(repo.resolve()), invoked_dirs)

    def test_dispatcher_heals_dirty_review_needed_before_reviewing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            seen: list[tuple[str, str]] = []

            def fake_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["pr", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {
                                    "number": 5,
                                    "headRefName": "feat/conflict",
                                    "headRefOid": "sha5",
                                    "mergeStateStatus": "DIRTY",
                                    "author": {"login": "owner1"},
                                    "labels": [{"name": "review:needed"}],
                                }
                            ]
                        ),
                        cmd_list,
                    )
                return _ok("[]", cmd_list)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                res = dispatcher.run_once(
                    repo,
                    runner=fake_gh,
                    reviewer_fn=lambda *a, **kw: (seen.append(("reviewer", "")) or {"state": "review_passed"}),
                    self_heal_fn=lambda *a, **kw: (seen.append(("self_heal", kw.get("mode", ""))) or {"state": "healed"}),
                )
            self.assertEqual(res["dispatched"], "self_heal")
            self.assertEqual(res["mode"], "rebase")
            self.assertEqual(seen, [("self_heal", "rebase")])

    def test_reviewer_defers_first_infra_failure_then_escalates_on_second(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            _, repo = self._setup_repo(base)
            _git(repo, "checkout", "-b", "feat/rev-retry")
            (repo / "src/mod.py").write_text("VALUE = 2\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "feat: bump value")
            _git(repo, "push", "-u", "origin", "feat/rev-retry")
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            _git(repo, "checkout", "main")

            comments: list[str] = []
            edits: list[list[str]] = []
            notifs: list[str] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[0] == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 7,
                                        "title": "feat: bump value",
                                        "headRefName": "feat/rev-retry",
                                        "headRefOid": head_sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/7",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        edits.append(cmd_list)
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker._invoke_phase", side_effect=ValueError("empty_agent_output in phase review")),
                patch("dev_infra.reviewer_worker.send_ops_notification", side_effect=lambda msg, **kw: notifs.append(msg)),
            ):
                r1 = reviewer_worker.run_once(repo, runner=fake_runner)
                self.assertEqual(r1["state"], "deferred_retry")
                self.assertEqual(r1["attempt"], 1)
                self.assertEqual(r1["max_attempts"], reviewer_worker.MAX_REVIEWER_INFRA_RETRIES)
                self.assertEqual(comments, [])
                self.assertEqual(edits, [])
                self.assertEqual(notifs, [])

                r2 = reviewer_worker.run_once(repo, runner=fake_runner)
                self.assertEqual(r2["state"], "failed")
                self.assertEqual(len(comments), 1)
                self.assertIn("auto:needs-human", comments[0])
                self.assertEqual(len(edits), 1)
                self.assertIn("auto:needs-human", edits[0])
                self.assertEqual(len(notifs), 1)

    def test_should_reship_blocks_risk_high_and_sensitive_rebased_prs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            comments = [{"author": {"login": "owner1"}, "body": "/ship"}]

            self.assertEqual(
                auto_heal.should_reship_after_heal(
                    comments,
                    {"risk:high"},
                    cfg,
                    mode="rebase",
                    delta_files=[],
                    clean_rebase=True,
                    pr_files=["src/mod.py"],
                ),
                (False, "risk_high_label"),
            )
            self.assertEqual(
                auto_heal.should_reship_after_heal(
                    comments,
                    set(),
                    cfg,
                    mode="rebase",
                    delta_files=[],
                    clean_rebase=True,
                    pr_files=["src/app/auth.py"],
                    is_sensitive_fn=lambda p: p.endswith("auth.py"),
                ),
                (False, "sensitive_pr:src/app/auth.py"),
            )
            self.assertEqual(
                auto_heal.should_reship_after_heal(
                    comments,
                    set(),
                    cfg,
                    mode="rebase",
                    delta_files=[],
                    clean_rebase=True,
                    pr_files=["src/locked.py"],
                    never_auto_ship_paths=["src/locked.py"],
                ),
                (False, "never_auto_ship_pr:src/locked.py"),
            )
            self.assertEqual(
                auto_heal.should_reship_after_heal(
                    comments,
                    set(),
                    cfg,
                    mode="rebase",
                    delta_files=[],
                    clean_rebase=True,
                    pr_files=["src/mod.py"],
                    never_auto_ship_paths=["src/locked.py"],
                    is_sensitive_fn=lambda p: p.endswith("auth.py"),
                ),
                (True, "clean_rebase_after_approval"),
            )

    def test_reviewer_escalates_safety_violation_immediately_on_first_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            _, repo = self._setup_repo(base)
            _git(repo, "checkout", "-b", "feat/sec-viol")
            (repo / "src/mod.py").write_text("VALUE = 3\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "feat: sec test")
            _git(repo, "push", "-u", "origin", "feat/sec-viol")
            head_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            _git(repo, "checkout", "main")

            comments: list[str] = []
            edits: list[list[str]] = []
            notifs: list[dict] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[0] == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 8,
                                        "title": "feat: sec test",
                                        "headRefName": "feat/sec-viol",
                                        "headRefOid": head_sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/8",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append(cmd_list[-1])
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        edits.append(cmd_list)
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker._invoke_phase", side_effect=autofix_worker.SafetyViolation("high_risk_path_touched")),
                patch("dev_infra.reviewer_worker.send_ops_notification", side_effect=lambda msg, **kw: notifs.append({"msg": msg, **kw})),
            ):
                r1 = reviewer_worker.run_once(repo, runner=fake_runner)
                self.assertEqual(r1["state"], "failed")
                self.assertEqual(len(comments), 1)
                self.assertIn("auto:needs-human", comments[0])
                self.assertEqual(len(edits), 1)
                self.assertIn("auto:needs-human", edits[0])
                self.assertEqual(len(notifs), 1)
                self.assertEqual(notifs[0]["severity"], "action")

    def test_timeout_error_message_is_path_free_and_design_auto_promote_uses_info(self) -> None:
        from dataclasses import replace
        from dev_infra.config import AutofixConfig

        self.assertEqual(AutofixConfig().phase_timeouts_seconds["review"], 480)
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            cfg_no_retry = replace(cfg, autofix=replace(cfg.autofix, transient_retries=0))

            def _timeout_runner(cmd, **kw):
                raise subprocess.TimeoutExpired(cmd, timeout=kw["timeout"])

            with self.assertRaises(autofix_worker.TransientError) as ctx:
                autofix_worker._invoke_phase(repo, cfg_no_retry, "review", "prompt", runner=_timeout_runner)
            msg = str(ctx.exception)
            self.assertEqual(msg, "phase_review_timeout: timed out after 480s")
            self.assertEqual(autofix_worker._sanitize_error_comment(msg, cfg), msg)

    def test_reviewer_repairs_labels_embeds_diff_and_dispatcher_unblocks_auto_merge(self) -> None:
        real_run = subprocess.run
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)

            # 1) _sanitized_agy_env sets DEVKIT_PROCEED=0 and _sanitize_error_comment scrubs local home paths
            env = autofix_worker._sanitized_agy_env()
            self.assertEqual(env.get("DEVKIT_PROCEED"), "0")
            self.assertEqual(
                autofix_worker._sanitize_error_comment("/Users/alice/Projects/app/src/x.py: boom", cfg),
                "<local-path>: boom",
            )

            # Prepare feature branch on origin
            _git(repo, "checkout", "-b", "feat/repair-pr")
            (repo / "src/mod.py").write_text("VALUE = 42\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "feat: update mod")
            _git(repo, "push", "-u", "origin", "feat/repair-pr")
            head_sha = real_run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "checkout", "main")

            # 2) Partial label failure with matching devkit-review-passed comment -> review_passed_repaired
            state_obj = {
                "round": 1,
                "last_reviewed_sha": head_sha,
                "open_findings": [],
                "resolved_history": [],
                "reopened_counts": {},
                "stall_rounds": 0,
                "last_open_count": 0,
            }
            passed_comment = [
                {
                    "author": {"login": "owner1"},
                    "body": (
                        f"<!-- devkit-review-passed: sha={head_sha} tier=3 round=1 -->\n"
                        f"{reviewer_worker.render_review_state(state_obj)}"
                    ),
                }
            ]
            edits: list[list[str]] = []

            def _make_gh(comments, labels):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    if Path(cmd_list[0]).name == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok(
                                json.dumps(
                                    [
                                        {
                                            "number": 9,
                                            "title": "feat: repair",
                                            "headRefName": "feat/repair-pr",
                                            "headRefOid": head_sha,
                                            "labels": [{"name": lbl} for lbl in labels],
                                            "author": {"login": "owner1"},
                                            "isDraft": True,
                                            "url": "https://github.com/example-owner/app/pull/9",
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(
                                json.dumps({"comments": comments, "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "edit"]:
                            edits.append(cmd_list)
                            return _ok("", cmd_list)
                        return _ok("", cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _runner

            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_rep = reviewer_worker.run_once(repo, runner=_make_gh(passed_comment, ["review:needed", "tier:3"]))
            self.assertEqual(res_rep["state"], "review_passed_repaired")
            self.assertEqual(res_rep["tier"], "3")
            self.assertEqual(len(edits), 2)
            self.assertIn("tier:3", edits[0])
            self.assertIn("review:passed", edits[1])
            self.assertIn("review:needed", edits[1])
            _, rev_state_path, _, _ = reviewer_worker.state_paths(cfg)
            self.assertEqual(json.loads(rev_state_path.read_text(encoding="utf-8"))["reviewed_shas"]["9"], head_sha)

            # 3) open_findings + stale review:needed -> changes_requested_repaired
            edits.clear()
            open_state = {
                "round": 1,
                "last_reviewed_sha": head_sha,
                "open_findings": [{"id": "F1", "category": "correctness_bug", "summary": "fix"}],
                "resolved_history": [],
                "reopened_counts": {},
                "stall_rounds": 0,
                "last_open_count": 1,
            }
            open_comment = [{"author": {"login": "owner1"}, "body": reviewer_worker.render_review_state(open_state)}]
            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_cr = reviewer_worker.run_once(repo, runner=_make_gh(open_comment, ["review:needed"]))
            self.assertEqual(res_cr["state"], "changes_requested_repaired")
            self.assertIn("review:changes-requested", edits[0])
            self.assertIn("review:needed", edits[0])

            # 4) Plain skipped_unchanged_sha still persists reviewed_shas
            rev_state_path.write_text(json.dumps({"reviewed_shas": {}}), encoding="utf-8")
            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_skip = reviewer_worker.run_once(repo, runner=_make_gh(passed_comment, ["review:passed", "tier:3"]))
            # review:needed is not present so _select_pr_for_review skips; test via pr_override or review:needed + already review:passed
            self.assertEqual(res_skip["state"], "idle")
            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_skip2 = reviewer_worker.run_once(
                    repo,
                    runner=_make_gh(
                        [{"author": {"login": "owner1"}, "body": reviewer_worker.render_review_state(state_obj)}],
                        ["review:needed"],
                    ),
                )
            self.assertEqual(res_skip2["state"], "skipped_unchanged_sha")
            self.assertEqual(json.loads(rev_state_path.read_text(encoding="utf-8"))["reviewed_shas"]["9"], head_sha)

            # 5) Reviewer embeds changed_files and bounded diff in round-1 AND round-2+ prompts
            seen_prompts: list[str] = []

            def _capture_invoke(wt, c, phase, prompt, **kw):
                seen_prompts.append(prompt)
                if "round 1" in prompt:
                    return {"findings": [], "summary": "ok"}
                return {"checklist_updates": {"F1": "resolved"}, "new_regressions": [], "summary": "ok"}

            old_state = dict(open_state, last_reviewed_sha="0" * 40)
            for comments_case in ([], [{"author": {"login": "owner1"}, "body": reviewer_worker.render_review_state(old_state)}]):
                with (
                    patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                    patch("dev_infra.reviewer_worker._invoke_phase", side_effect=_capture_invoke),
                    patch("dev_infra.reviewer_worker.send_ops_notification"),
                ):
                    reviewer_worker.run_once(repo, runner=_make_gh(comments_case, ["review:needed"]))
            self.assertEqual(len(seen_prompts), 2)
            for p in seen_prompts:
                self.assertIn("Changed files (1): ['src/mod.py']", p)
                self.assertIn("VALUE = 42", p)
                self.assertIn("without pipes or redirections", p)

            # 6) dispatcher.try_auto_merge_pr tries gh pr merge FIRST on BEHIND + SUCCESS; falls back to update-branch on failure
            merge_calls: list[list[str]] = []

            def _make_behind_runner(merge_rc: int):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                    cmd_list = [str(c) for c in cmd]
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "state": "OPEN",
                                    "baseRefName": "main",
                                    "headRefOid": head_sha,
                                    "headRepositoryOwner": {"login": "example-owner"},
                                    "headRepository": {"name": "app"},
                                    "labels": [{"name": "review:passed"}, {"name": "tier:3"}],
                                    "files": [{"path": "src/mod.py", "additions": 2, "deletions": 1}],
                                    "comments": passed_comment,
                                    "isDraft": False,
                                    "mergeStateStatus": "BEHIND",
                                    "url": "https://github.com/example-owner/app/pull/9",
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "merge"]:
                        merge_calls.append(cmd_list)
                        return subprocess.CompletedProcess(cmd_list, merge_rc, "", "cannot merge" if merge_rc else "")
                    if cmd_list[1] == "api" and any("update-branch" in c for c in cmd_list):
                        merge_calls.append(cmd_list)
                        return _ok("{}", cmd_list)
                    if cmd_list[1] == "api":
                        return _ok(
                            json.dumps({"check_runs": [{"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "success"}]}),
                            cmd_list,
                        )
                    return _ok("", cmd_list)

                return _runner

            pr_stub = {"number": 9, "headRefOid": head_sha, "labels": [{"name": "review:passed"}, {"name": "tier:3"}]}
            with patch("dev_infra.dispatcher.send_ops_notification"):
                m_ok = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=_make_behind_runner(0))
            self.assertTrue(m_ok["merged"])
            self.assertEqual(len(merge_calls), 1)
            self.assertEqual(merge_calls[0][1:3], ["pr", "merge"])

            merge_calls.clear()
            m_fb = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=_make_behind_runner(1))
            self.assertEqual(m_fb["state"], "updating_branch")
            self.assertEqual(len(merge_calls), 2)
            self.assertEqual(merge_calls[0][1:3], ["pr", "merge"])
            self.assertIn("update-branch", " ".join(merge_calls[1]))

            # 7) dispatcher.run_once defers UNSTABLE review:needed PR with failing CI to self_heal(ci_fix), but reviews when checks pass
            def _make_unstable_runner(check_conclusion: str):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                    cmd_list = [str(c) for c in cmd]
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 12,
                                        "headRefName": "feat/unstable",
                                        "headRefOid": "b" * 40,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "mergeStateStatus": "UNSTABLE",
                                        "baseRefName": "main",
                                        "headRepository": {"name": "app"},
                                        "headRepositoryOwner": {"login": "example-owner"},
                                        "url": "https://github.com/example-owner/app/pull/12",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1] == "api" and "check-runs" in cmd_list[2]:
                        return _ok(
                            json.dumps(
                                {
                                    "check_runs": [
                                        {"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": check_conclusion}
                                    ]
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok("[]", cmd_list)
                    return _ok("{}", cmd_list)

                return _runner

            rev_state_path.write_text(json.dumps({"reviewed_shas": {}}), encoding="utf-8")
            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                d_fail = dispatcher.run_once(
                    repo,
                    dry_run=True,
                    self_heal_fn=lambda *a, **kw: {"state": "healed"},
                    runner=_make_unstable_runner("failure"),
                )
            self.assertEqual(d_fail["dispatched"], "self_heal")
            self.assertEqual(d_fail["mode"], "ci_fix")
            self.assertEqual(d_fail["pr"], 12)

            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                d_ok = dispatcher.run_once(
                    repo,
                    dry_run=True,
                    self_heal_fn=lambda *a, **kw: {"state": "healed"},
                    runner=_make_unstable_runner("success"),
                )
            self.assertEqual(d_ok["dispatched"], "reviewer")
            self.assertEqual(d_ok["pr"], 12)

    def test_extract_json_object_and_invoke_phase_stderr_diagnostic(self) -> None:
        self.assertEqual(
            autofix_worker._extract_json_object("Note {not json} here\n{\"status\":\"ok\",\"summary\":\"done\"}"),
            {"status": "ok", "summary": "done"},
        )
        self.assertEqual(
            autofix_worker._extract_json_object(
                "Intro\n```json\n{\"status\": \"ok\", \"meta\": {\"k\": 1}}\n```\nTrailing {brace}"
            ),
            {"status": "ok", "meta": {"k": 1}},
        )
        self.assertEqual(
            autofix_worker._extract_json_object('{"status": "ok", "summary": "first"} then {"other": 1}'),
            {"status": "ok", "summary": "first"},
        )
        self.assertEqual(
            autofix_worker._extract_json_object('{"a": 1} {"b": 2}'),
            {"b": 2},
        )
        # F1: earlier fenced snippet must not shadow a trailing raw JSON payload.
        f1_raw = (
            'Config:\n```json\n{"project": "app"}\n```\n'
            '{"findings": [{"category": "security_privacy", "summary": "bypass"}], "summary": "blocked"}'
        )
        self.assertEqual(
            autofix_worker._extract_json_object(f1_raw),
            {"findings": [{"category": "security_privacy", "summary": "bypass"}], "summary": "blocked"},
        )
        self.assertEqual(
            autofix_worker._extract_json_object(
                'Quoted:\n```json\n{"status": "ok", "summary": "quoted"}\n```\n'
                '{"status": "ok", "summary": "final"}'
            ),
            {"status": "ok", "summary": "final"},
        )
        self.assertEqual(
            autofix_worker._extract_json_object(
                'Before {"status": "ok", "summary": "earlier"}\n'
                '```json\n{"findings": [], "summary": "final"}\n```'
            ),
            {"findings": [], "summary": "final"},
        )
        # F2: tier1_safe_audit and other caller schemas must be recognized as preferred keys.
        f2_raw = (
            'Diff snippet {"status": "ok", "summary": "done"}.\n'
            '{"safety_verdict": "unsafe_block", "reversibility": "irreversible", '
            '"risk_summary": "bad", "blocking_security_issues": [{"summary": "x"}]}'
        )
        self.assertEqual(
            autofix_worker._extract_json_object(f2_raw),
            {
                "safety_verdict": "unsafe_block",
                "reversibility": "irreversible",
                "risk_summary": "bad",
                "blocking_security_issues": [{"summary": "x"}],
            },
        )
        for payload in (
            {"checklist_updates": {"F1": "resolved"}, "new_regressions": []},
            {"proposals": [{"title": "Add test"}]},
            {"findings": [{"category": "correctness_bug", "summary": "bug"}]},
        ):
            self.assertEqual(
                autofix_worker._extract_json_object(
                    'Diff snippet {"status": "ok"}.\n' + json.dumps(payload)
                ),
                payload,
            )
        self.assertIsNone(autofix_worker._extract_json_object("plain prose with no json"))

        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = autofix_worker.load_project_config(repo)

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                return subprocess.CompletedProcess(
                    cmd, 0, stdout="aborted after denial", stderr="permission auto-denied in print mode"
                )

            with self.assertRaisesRegex(ValueError, r"invalid_json in phase green: permission auto-denied"):
                autofix_worker._invoke_phase(repo, cfg, "green", "prompt", runner=fake_runner)

    def test_ci_fix_rebase_first_fast_path_and_fallback_with_utc_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            # Configure verify.tier1 to assert UTC and require flag.txt == "fixed" and extra.txt != "bad"
            cfg_path = repo / ".dev-infra.json"
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
            check_cmd = [
                sys.executable,
                "-c",
                (
                    "import os, pathlib; "
                    "assert os.environ.get('TZ') == 'UTC'; "
                    "assert pathlib.Path('flag.txt').read_text().strip() == 'fixed'; "
                    "assert not pathlib.Path('extra.txt').exists() or pathlib.Path('extra.txt').read_text().strip() != 'bad'"
                ),
            ]
            cfg_obj["verify"] = {"tier0": check_cmd, "tier1": check_cmd}
            (repo / "flag.txt").write_text("broken\n", encoding="utf-8")
            cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
            _git(repo, "add", ".dev-infra.json", "flag.txt")
            _git(repo, "commit", "-m", "chore: broken base")
            _git(repo, "push", "origin", "main")

            # PR branch created from broken base
            _git(repo, "checkout", "-b", "autofix/issue-91")
            (repo / "note.txt").write_text("pr change\n", encoding="utf-8")
            _git(repo, "add", "note.txt")
            _git(repo, "commit", "-m", "feat: note")
            _git(repo, "push", "-u", "origin", "autofix/issue-91")

            # Fix lands on origin/main
            _git(repo, "checkout", "main")
            (repo / "flag.txt").write_text("fixed\n", encoding="utf-8")
            _git(repo, "add", "flag.txt")
            _git(repo, "commit", "-m", "fix: repair flag")
            _git(repo, "push", "origin", "main")

            # (a) Rebase-first resolves CI without invoking agy and auto-reships prior /ship
            agy_calls: list[list[str]] = []
            gh_comments: list[str] = []
            real_run = subprocess.run

            def _make_runner(pr_branch: str, agy_side_effect=None):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(
                                json.dumps(
                                    {
                                        "number": 91,
                                        "title": "feat: note",
                                        "headRefName": pr_branch,
                                        "headRefOid": "abc",
                                        "labels": [{"name": "review:passed"}, {"name": "tier:3"}],
                                        "author": {"login": "owner1"},
                                        "comments": [{"author": {"login": "owner1"}, "body": "/ship"}],
                                        "files": [{"path": "note.txt"}],
                                        "url": "https://github.com/example-owner/app/pull/91",
                                    }
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "comment"] and "--body" in cmd_list:
                            gh_comments.append(cmd_list[cmd_list.index("--body") + 1])
                        return _ok("", cmd_list)
                    if head == "git" and "push" in cmd_list:
                        return _ok("", cmd_list)
                    if head == "agy":
                        agy_calls.append(cmd_list)
                        if agy_side_effect is not None and cwd is not None:
                            agy_side_effect(Path(cwd))
                        return _ok(json.dumps({"status": "ok", "summary": "fallback fix"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _runner

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                r_fast = autofix_worker.run_pr_self_heal(
                    repo, pr_number=91, mode="ci_fix", ci_summary="flag broken", runner=_make_runner("autofix/issue-91")
                )
            self.assertEqual(r_fast["state"], "healed")
            self.assertTrue(r_fast["rebase_resolved_ci"])
            self.assertTrue(r_fast["clean_rebase"])
            self.assertTrue(r_fast["reshipped"])
            self.assertEqual(agy_calls, [])
            self.assertIn("/ship", gh_comments)

            # (b) When clean rebase succeeds but post-rebase still fails, resets to pre_heal_sha and invokes agy with headless rules
            _git(repo, "checkout", "-b", "autofix/issue-92", "HEAD~1")
            (repo / "extra.txt").write_text("bad\n", encoding="utf-8")
            _git(repo, "add", "extra.txt")
            _git(repo, "commit", "-m", "chore: pr introduces failing extra")
            _git(repo, "push", "-u", "origin", "autofix/issue-92")
            _git(repo, "checkout", "main")
            pre_sha_92 = subprocess.run(
                ["git", "rev-parse", "origin/autofix/issue-92"],
                cwd=repo,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            seen_head_in_agy: list[str] = []

            def _fix_flag(wt_path: Path) -> None:
                seen_head_in_agy.append(
                    subprocess.run(
                        ["git", "rev-parse", "HEAD"],
                        cwd=wt_path,
                        check=True,
                        capture_output=True,
                        text=True,
                    ).stdout.strip()
                )
                (wt_path / "flag.txt").write_text("fixed\n", encoding="utf-8")
                (wt_path / "extra.txt").write_text("good\n", encoding="utf-8")

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                r_fb = autofix_worker.run_pr_self_heal(
                    repo,
                    pr_number=92,
                    mode="ci_fix",
                    ci_summary="flag broken",
                    runner=_make_runner("autofix/issue-92", agy_side_effect=_fix_flag),
                )
            self.assertEqual(r_fb["state"], "healed")
            self.assertFalse(r_fb["rebase_resolved_ci"])
            self.assertEqual(len(agy_calls), 1)
            self.assertEqual(seen_head_in_agy, [pre_sha_92])
            prompt_arg = next(a for a in agy_calls[0] if a.startswith("-p="))
            self.assertIn("BypassSandbox=true", prompt_arg)
            self.assertIn("Do NOT run git add, git commit, or git push", prompt_arg)

    def test_quota_429_defers_reviewer_revision_and_dispatcher_without_retrying(self) -> None:
        self.assertFalse(autofix_worker._is_transient_error(RuntimeError("RESOURCE_EXHAUSTED: code 429")))
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-77")
            (repo / "src/mod.py").write_text("VALUE = 77\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#77)")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-77")
            _git(repo, "checkout", "main")

            marker = reviewer_worker.render_review_state(
                {
                    "round": 1,
                    "last_reviewed_sha": sha,
                    "open_findings": [{"id": "F1", "severity": "medium", "summary": "fix"}],
                    "resolved_history": [],
                    "reopened_counts": {},
                    "stall_rounds": 0,
                    "last_open_count": 1,
                }
            )
            comments: list[str] = []
            edits: list[list[str]] = []
            real_run = subprocess.run
            active_label = ["review:needed"]
            view_comments: list[dict] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 77,
                                        "title": "fix(#77)",
                                        "headRefName": "autofix/issue-77",
                                        "headRefOid": sha,
                                        "labels": [{"name": active_label[0]}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/77",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "comments": view_comments,
                                    "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}],
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append(cmd_list[-1])
                    if cmd_list[1:3] == ["pr", "edit"]:
                        edits.append(cmd_list)
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            quota_exc = RuntimeError("RESOURCE_EXHAUSTED: code 429. Resets in 20m.")
            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker._invoke_phase", side_effect=quota_exc),
            ):
                r_rev = reviewer_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(r_rev["state"], "quota_deferred")
            self.assertGreater(r_rev["retry_after"], time.time())
            self.assertEqual(comments, [])
            self.assertEqual(edits, [])

            # Dispatcher skips PR #77 during active cooldown
            dispatched: list[str] = []
            with patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"):
                d_skip = dispatcher.run_once(
                    repo,
                    runner=fake_runner,
                    reviewer_fn=lambda *a, **kw: (dispatched.append("rev") or {"state": "review_passed"}),
                    revision_fn=lambda *a, **kw: (dispatched.append("fix") or {"state": "revision_pushed"}),
                )
            self.assertEqual(dispatched, [])
            self.assertNotEqual(d_skip.get("dispatched"), "review")

            # Revision worker also defers on quota 429 without escalating
            active_label[0] = "review:changes-requested"
            view_comments.append({"author": {"login": "owner1"}, "body": marker})
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=quota_exc),
            ):
                r_fix = autofix_worker.run_pr_revision(repo, pr_override=77, runner=fake_runner)
            self.assertEqual(r_fix["state"], "quota_deferred")
            self.assertGreater(r_fix["retry_after"], time.time())
            self.assertEqual(comments, [])
            self.assertEqual(edits, [])

    def test_dispatcher_priority35_recovers_stale_ci_and_infra_and_blocks_protected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            old_base = "1" * 40
            new_base = subprocess.run(["git", "rev-parse", "origin/main"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            old_infra = "2" * 40
            new_infra = "3" * 40
            pr_sha = "4" * 40
            stale_marker = auto_heal.render_escalation_marker(
                "stale_ci", base_sha=old_base, sha=pr_sha, restore_label="review:needed"
            )
            infra_marker = auto_heal.render_escalation_marker(
                "infra", dev_infra_sha=old_infra, sha=pr_sha, restore_label="review:needed"
            )

            # Seed reviewer infra_failures and autofix revision_attempts to verify clearing on infra recovery
            rev_sp = reviewer_worker.state_paths(cfg)[1]
            af_sp = autofix_worker.state_paths(cfg)[1]
            rev_sp.parent.mkdir(parents=True, exist_ok=True)
            af_sp.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(rev_sp.parent, 0o700)
            os.chmod(af_sp.parent, 0o700)
            rev_sp.write_text(json.dumps({"infra_failures": {f"82:{pr_sha}": 2}}), encoding="utf-8")
            af_sp.write_text(json.dumps({"revision_attempts": {f"82:{pr_sha}": 2}}), encoding="utf-8")
            os.chmod(rev_sp, 0o600)
            os.chmod(af_sp, 0o600)

            pr_list_data: list[dict] = []
            pr_views: dict[int, dict] = {}
            label_edits: list[list[str]] = []
            comments: list[tuple[str, str]] = []
            recover_calls: list[int] = []
            recover_result = {"state": "not_recovered"}
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(json.dumps(pr_list_data), cmd_list)
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps(pr_views[int(cmd_list[3])]), cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        label_edits.append(cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        comments.append((cmd_list[3], cmd_list[-1]))
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            def _make_pr(num: int, extra_labels: list[str] | None = None) -> dict:
                return {
                    "number": num,
                    "headRefName": f"feat/p-{num}",
                    "headRefOid": pr_sha,
                    "labels": [{"name": "auto:needs-human"}] + [{"name": l} for l in (extra_labels or [])],
                    "author": {"login": "owner1"},
                }

            # (a) Refuse risk:high, sensitive/never_auto_ship_paths, and newer unmarked auto:needs-human
            pr_list_data = [_make_pr(80, ["risk:high"]), _make_pr(81), _make_pr(83)]
            pr_views = {
                80: {"comments": [{"author": {"login": "owner1"}, "body": infra_marker}], "files": [{"path": "note.txt"}]},
                81: {"comments": [{"author": {"login": "owner1"}, "body": infra_marker}], "files": [{"path": "src/auth.py"}]},
                83: {
                    "comments": [
                        {"author": {"login": "owner1"}, "body": infra_marker},
                        {"author": {"login": "owner1"}, "body": "Manual hold: auto:needs-human"},
                    ],
                    "files": [{"path": "note.txt"}],
                },
            }
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_blocked = dispatcher.run_once(repo, runner=fake_runner)
            self.assertNotIn(res_blocked.get("dispatched"), ("recover_infra", "recover_stale_ci"))
            self.assertEqual(label_edits, [])

            # (b) stale_ci returning not_recovered is deduped for same base_sha
            pr_list_data = [_make_pr(84)]
            pr_views = {84: {"comments": [{"author": {"login": "owner1"}, "body": stale_marker}], "files": [{"path": "note.txt"}]}}
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
                patch("dev_infra.autofix_worker.try_recover_stale_ci_pr", side_effect=lambda *a, **kw: (recover_calls.append(kw["pr_number"]) or recover_result)),
            ):
                dispatcher.run_once(repo, runner=fake_runner)
                dispatcher.run_once(repo, runner=fake_runner)
            self.assertEqual(recover_calls, [84])
            af_saved = json.loads(af_sp.read_text(encoding="utf-8"))
            self.assertTrue(af_saved["stale_ci_checked"][f"84:{new_base}"])

            # (c) stale_ci recovers when try_recover_stale_ci_pr succeeds (on fresh base_sha key)
            af_saved["stale_ci_checked"] = {}
            af_sp.write_text(json.dumps(af_saved), encoding="utf-8")
            recover_result = {"state": "recovered", "pr": 84}
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
                patch("dev_infra.autofix_worker.try_recover_stale_ci_pr", return_value=recover_result),
            ):
                res_sc = dispatcher.run_once(repo, runner=fake_runner)
            self.assertEqual(res_sc["dispatched"], "recover_stale_ci")
            self.assertEqual(res_sc["pr"], 84)

            # (d) infra recovers when dev-infra SHA advances and clears failure counters
            pr_list_data = [_make_pr(82)]
            pr_views = {82: {"comments": [{"author": {"login": "owner1"}, "body": infra_marker}], "files": [{"path": "note.txt"}]}}
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_inf = dispatcher.run_once(repo, runner=fake_runner)
            self.assertEqual(res_inf["dispatched"], "recover_infra")
            self.assertEqual(res_inf["pr"], 82)
            self.assertEqual(res_inf["restore"], "review:needed")
            self.assertEqual(json.loads(rev_sp.read_text(encoding="utf-8"))["infra_failures"], {})
            self.assertEqual(json.loads(af_sp.read_text(encoding="utf-8"))["revision_attempts"], {})
            self.assertTrue(any("--add-label" in e and "review:needed" in e for e in label_edits))

    def test_recover_infra_emits_terminal_marker_dedups_and_requires_label_edit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            old_infra = "2" * 40
            new_infra = "3" * 40
            pr_sha = "4" * 40
            infra_marker = auto_heal.render_escalation_marker(
                "infra", dev_infra_sha=old_infra, sha=pr_sha, restore_label="review:needed"
            )
            af_sp = autofix_worker.state_paths(cfg)[1]
            rev_sp = reviewer_worker.state_paths(cfg)[1]
            af_sp.parent.mkdir(parents=True, exist_ok=True)
            rev_sp.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(af_sp.parent, 0o700)
            os.chmod(rev_sp.parent, 0o700)
            af_sp.write_text(json.dumps({"revision_attempts": {f"82:{pr_sha}": 2}}), encoding="utf-8")
            os.chmod(af_sp, 0o600)

            pr_comments: list[dict] = [{"author": {"login": "owner1"}, "body": infra_marker}]
            posted_comments: list[str] = []
            label_edits: list[list[str]] = []
            edit_rc = [1]
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 82,
                                        "headRefName": "feat/p-82",
                                        "headRefOid": pr_sha,
                                        "labels": [{"name": "auto:needs-human"}],
                                        "author": {"login": "owner1"},
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": pr_comments, "files": [{"path": "note.txt"}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        label_edits.append(cmd_list)
                        return subprocess.CompletedProcess(cmd_list, edit_rc[0], "", "edit failed" if edit_rc[0] else "")
                    if cmd_list[1:3] == ["pr", "comment"]:
                        body = cmd_list[cmd_list.index("--body") + 1] if "--body" in cmd_list else cmd_list[-1]
                        posted_comments.append(body)
                        pr_comments.append({"author": {"login": "owner1"}, "body": body})
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            # (a) Failed label edit must NOT comment or return recover_infra
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_fail = dispatcher.run_once(repo, runner=fake_runner)
            self.assertNotEqual(res_fail.get("dispatched"), "recover_infra")
            self.assertEqual(posted_comments, [])

            # (b) Succeeding label edit posts kind=recovered marker, clears revision_attempts, and records infra_recovered
            edit_rc[0] = 0
            label_edits.clear()
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_ok = dispatcher.run_once(repo, runner=fake_runner)
            self.assertEqual(res_ok["dispatched"], "recover_infra")
            self.assertEqual(len(posted_comments), 1)
            self.assertIn(
                auto_heal.render_escalation_marker("recovered", dev_infra_sha=new_infra, sha=pr_sha),
                posted_comments[0],
            )
            af_saved = json.loads(af_sp.read_text(encoding="utf-8"))
            self.assertEqual(af_saved["revision_attempts"], {})
            self.assertTrue(af_saved["infra_recovered"][f"82:{pr_sha}:{new_infra}"])

            # (c) Subsequent arbiter owner_question comment (no literal blocking tokens) with auto:needs-human
            # does NOT re-trigger recover_infra (both via local dedup AND via recovery marker with cleared state)
            pr_comments.append({"author": {"login": "owner1"}, "body": "Arbiter owner_question: please clarify API shape."})
            label_edits.clear()
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_dedup = dispatcher.run_once(repo, runner=fake_runner)
            self.assertNotEqual(res_dedup.get("dispatched"), "recover_infra")
            self.assertEqual(label_edits, [])

            # Clear local infra_recovered state to prove kind=recovered marker alone prevents loop
            af_sp.write_text(json.dumps({}), encoding="utf-8")
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_marker = dispatcher.run_once(repo, runner=fake_runner)
            self.assertNotEqual(res_marker.get("dispatched"), "recover_infra")
            self.assertEqual(label_edits, [])

            # Remove recovery marker to prove local infra_recovered state alone prevents loop
            pr_comments[:] = [
                {"author": {"login": "owner1"}, "body": infra_marker},
                {"author": {"login": "owner1"}, "body": "Arbiter owner_question: please clarify API shape."},
            ]
            af_sp.write_text(json.dumps({"infra_recovered": {f"82:{pr_sha}:{new_infra}": True}}), encoding="utf-8")
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=new_infra),
            ):
                res_state_only = dispatcher.run_once(repo, runner=fake_runner)
            self.assertNotEqual(res_state_only.get("dispatched"), "recover_infra")
            self.assertEqual(label_edits, [])

    def test_transient_error_excludes_all_quota_tokens_and_invoke_phase_no_retry(self) -> None:
        for tok in (*auto_heal._QUOTA_TOKENS, "RESOURCE_EXHAUSTED: code 429 rate limit exceeded"):
            self.assertFalse(autofix_worker._is_transient_error(RuntimeError(tok)), msg=tok)
        self.assertTrue(autofix_worker._is_transient_error(RuntimeError("503 temporarily unavailable")))

        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            calls: list[list[str]] = []

            def quota_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                calls.append([str(c) for c in cmd])
                return subprocess.CompletedProcess(
                    cmd, 1, "", "RESOURCE_EXHAUSTED: code 429 rate limit exceeded"
                )

            with self.assertRaises(ValueError):
                autofix_worker._invoke_phase(repo, cfg, "green", "prompt", runner=quota_runner)
            self.assertEqual(len(calls), 1)

    def test_try_recover_stale_ci_pr_direct_and_error_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            cfg_path = repo / ".dev-infra.json"
            cfg_obj = json.loads(cfg_path.read_text(encoding="utf-8"))
            check_cmd = [
                sys.executable,
                "-c",
                (
                    "import os, pathlib; "
                    "assert os.environ.get('TZ') == 'UTC'; "
                    "assert pathlib.Path('flag.txt').read_text().strip() == 'fixed'; "
                    "assert not pathlib.Path('extra.txt').exists() or pathlib.Path('extra.txt').read_text().strip() != 'bad'"
                ),
            ]
            cfg_obj["verify"] = {"tier0": check_cmd, "tier1": check_cmd}
            (repo / "flag.txt").write_text("broken\n", encoding="utf-8")
            cfg_path.write_text(json.dumps(cfg_obj, indent=2) + "\n", encoding="utf-8")
            _git(repo, "add", ".dev-infra.json", "flag.txt")
            _git(repo, "commit", "-m", "chore: broken base")
            _git(repo, "push", "origin", "main")
            old_base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            # PR 95: clean PR on broken base (rebase fixes CI)
            _git(repo, "checkout", "-b", "autofix/issue-95")
            (repo / "note95.txt").write_text("ok\n", encoding="utf-8")
            _git(repo, "add", "note95.txt")
            _git(repo, "commit", "-m", "feat: note95")
            _git(repo, "push", "-u", "origin", "autofix/issue-95")
            pr95_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            # PR 96: introduces its own failure (rebase does not fix CI)
            _git(repo, "checkout", "-b", "autofix/issue-96", old_base)
            (repo / "extra.txt").write_text("bad\n", encoding="utf-8")
            _git(repo, "add", "extra.txt")
            _git(repo, "commit", "-m", "chore: bad extra")
            _git(repo, "push", "-u", "origin", "autofix/issue-96")

            # Fix lands on origin/main
            _git(repo, "checkout", "main")
            (repo / "flag.txt").write_text("fixed\n", encoding="utf-8")
            _git(repo, "add", "flag.txt")
            _git(repo, "commit", "-m", "fix: repair flag")
            _git(repo, "push", "origin", "main")
            new_base = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            real_run = subprocess.run
            af_sp = autofix_worker.state_paths(cfg)[1]

            def _make_gh_runner(
                pr_payload: dict,
                *,
                pushes: list[list[str]],
                edits: list[list[str]],
                comments: list[str],
                fail_worktree_add: bool = False,
                fail_push: bool = False,
                pr_list: list[dict] | None = None,
            ):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok(json.dumps(pr_list or []), cmd_list)
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(json.dumps(pr_payload), cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            edits.append(cmd_list)
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["pr", "comment"] and "--body" in cmd_list:
                            comments.append(cmd_list[cmd_list.index("--body") + 1])
                            return _ok("", cmd_list)
                        return _ok("", cmd_list)
                    if head == "git" and cmd_list[1:3] == ["worktree", "add"] and fail_worktree_add:
                        proc = subprocess.CompletedProcess(cmd_list, 128, "", "worktree add failed")
                        if check:
                            raise subprocess.CalledProcessError(128, cmd_list, output="", stderr="worktree add failed")
                        return proc
                    if head == "git" and "push" in cmd_list:
                        pushes.append(cmd_list)
                        if fail_push:
                            proc = subprocess.CompletedProcess(cmd_list, 1, "", "rejected force-with-lease")
                            if check:
                                raise subprocess.CalledProcessError(1, cmd_list, output="", stderr="rejected force-with-lease")
                            return proc
                        return _ok("", cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _runner

            # (1) protected_pr refusal for risk:high and sensitive path
            for payload in (
                {"headRefName": "autofix/issue-95", "labels": [{"name": "auto:needs-human"}, {"name": "risk:high"}], "comments": [], "files": [{"path": "note95.txt"}]},
                {"headRefName": "autofix/issue-95", "labels": [{"name": "auto:needs-human"}], "comments": [], "files": [{"path": "src/auth.py"}]},
            ):
                pushes, edits, comments = [], [], []
                with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                    out = autofix_worker.try_recover_stale_ci_pr(
                        repo, pr_number=95, runner=_make_gh_runner(payload, pushes=pushes, edits=edits, comments=comments)
                    )
                self.assertEqual(out["state"], "not_recovered")
                self.assertEqual(out["reason"], "protected_pr")
                self.assertEqual(pushes, [])

            # (2) rebase_did_not_fix_ci cleans up worktree without push or label edit
            pushes, edits, comments = [], [], []
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                out = autofix_worker.try_recover_stale_ci_pr(
                    repo,
                    pr_number=96,
                    runner=_make_gh_runner(
                        {"headRefName": "autofix/issue-96", "labels": [{"name": "auto:needs-human"}], "comments": [], "files": [{"path": "extra.txt"}]},
                        pushes=pushes,
                        edits=edits,
                        comments=comments,
                    ),
                )
            self.assertEqual(out["state"], "not_recovered")
            self.assertEqual(out["reason"], "rebase_did_not_fix_ci")
            self.assertEqual(pushes, [])
            self.assertEqual(edits, [])
            self.assertFalse((cfg.paths.worktree_root / "recover-pr-96").exists())

            # (3) F3: git worktree add failure returns structured not_recovered
            pushes, edits, comments = [], [], []
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                out_wt = autofix_worker.try_recover_stale_ci_pr(
                    repo,
                    pr_number=95,
                    runner=_make_gh_runner(
                        {"headRefName": "autofix/issue-95", "labels": [{"name": "auto:needs-human"}], "comments": [], "files": [{"path": "note95.txt"}]},
                        pushes=pushes,
                        edits=edits,
                        comments=comments,
                        fail_worktree_add=True,
                    ),
                )
            self.assertEqual(out_wt["state"], "not_recovered")
            self.assertEqual(out_wt["reason"], "recovery_error")
            self.assertFalse((cfg.paths.worktree_root / "recover-pr-95").exists())

            # (4) F3: git push failure inside dispatcher.run_once cleans worktree, does not crash, and records stale_ci_checked
            stale_marker = auto_heal.render_escalation_marker(
                "stale_ci", base_sha=old_base, sha=pr95_sha, restore_label="review:needed"
            )
            pushes, edits, comments = [], [], []
            with (
                patch("dev_infra.dispatcher.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value="9" * 40),
            ):
                d_out = dispatcher.run_once(
                    repo,
                    runner=_make_gh_runner(
                        {
                            "headRefName": "autofix/issue-95",
                            "labels": [{"name": "auto:needs-human"}],
                            "comments": [{"author": {"login": "owner1"}, "body": stale_marker}],
                            "files": [{"path": "note95.txt"}],
                        },
                        pushes=pushes,
                        edits=edits,
                        comments=comments,
                        fail_push=True,
                        pr_list=[
                            {
                                "number": 95,
                                "headRefName": "autofix/issue-95",
                                "headRefOid": pr95_sha,
                                "labels": [{"name": "auto:needs-human"}],
                                "author": {"login": "owner1"},
                            }
                        ],
                    ),
                )
            self.assertNotEqual(d_out.get("dispatched"), "recover_stale_ci")
            self.assertEqual(len(pushes), 1)
            self.assertFalse((cfg.paths.worktree_root / "recover-pr-95").exists())
            af_saved = json.loads(af_sp.read_text(encoding="utf-8"))
            self.assertTrue(af_saved["stale_ci_checked"][f"95:{new_base}"])

            # (5) Rebase fixes CI WITHOUT prior /ship -> adds review:needed, pops pr_heal_attempts, no /ship
            af_saved["pr_heal_attempts"] = {"95": 2}
            af_sp.write_text(json.dumps(af_saved), encoding="utf-8")
            pushes, edits, comments = [], [], []
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                out_ok = autofix_worker.try_recover_stale_ci_pr(
                    repo,
                    pr_number=95,
                    runner=_make_gh_runner(
                        {"headRefName": "autofix/issue-95", "labels": [{"name": "auto:needs-human"}], "comments": [], "files": [{"path": "note95.txt"}]},
                        pushes=pushes,
                        edits=edits,
                        comments=comments,
                    ),
                )
            self.assertEqual(out_ok["state"], "recovered")
            self.assertFalse(out_ok["reshipped"])
            self.assertTrue(any("--force-with-lease" in p for p in pushes))
            self.assertEqual(len(edits), 1)
            self.assertIn("auto:needs-human", edits[0])
            self.assertIn("review:needed", edits[0])
            self.assertNotIn("/ship", comments)
            self.assertNotIn("95", json.loads(af_sp.read_text(encoding="utf-8")).get("pr_heal_attempts", {}))
            self.assertFalse((cfg.paths.worktree_root / "recover-pr-95").exists())

            # (6) Rebase fixes CI WITH prior authorized /ship -> omits review:needed, posts /ship, pops pr_heal_attempts
            af_saved = json.loads(af_sp.read_text(encoding="utf-8"))
            af_saved["pr_heal_attempts"] = {"95": 1}
            af_sp.write_text(json.dumps(af_saved), encoding="utf-8")
            pushes, edits, comments = [], [], []
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                out_ship = autofix_worker.try_recover_stale_ci_pr(
                    repo,
                    pr_number=95,
                    runner=_make_gh_runner(
                        {
                            "headRefName": "autofix/issue-95",
                            "labels": [{"name": "auto:needs-human"}],
                            "comments": [{"author": {"login": "owner1"}, "body": "/ship"}],
                            "files": [{"path": "note95.txt"}],
                        },
                        pushes=pushes,
                        edits=edits,
                        comments=comments,
                    ),
                )
            self.assertEqual(out_ship["state"], "recovered")
            self.assertTrue(out_ship["reshipped"])
            self.assertEqual(len(edits), 1)
            self.assertIn("auto:needs-human", edits[0])
            self.assertNotIn("--add-label", edits[0])
            self.assertIn("/ship", comments)
            self.assertNotIn("95", json.loads(af_sp.read_text(encoding="utf-8")).get("pr_heal_attempts", {}))
            self.assertFalse((cfg.paths.worktree_root / "recover-pr-95").exists())

    def test_self_heal_quota_rollback_and_stale_ci_marker_emission(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            _git(repo, "checkout", "-b", "autofix/issue-93")
            (repo / "src/mod.py").write_text("VALUE = 93\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#93)")
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-93")
            _git(repo, "checkout", "main")
            origin_main_sha = subprocess.run(["git", "rev-parse", "origin/main"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

            af_sp = autofix_worker.state_paths(cfg)[1]
            af_sp.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(af_sp.parent, 0o700)
            af_sp.write_text(
                json.dumps(
                    {
                        "pr_heal_attempts": {
                            "93": 1,
                            "94": int(cfg.autofix.max_ci_heal_attempts),
                        }
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(af_sp, 0o600)

            comments: list[str] = []
            edits: list[list[str]] = []
            real_run = subprocess.run

            def _make_runner(pr_num: int):
                def _runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    if Path(cmd_list[0]).name == "gh":
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(
                                json.dumps(
                                    {
                                        "number": pr_num,
                                        "title": f"fix(#{pr_num})",
                                        "headRefName": "autofix/issue-93",
                                        "headRefOid": pr_sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "url": f"https://github.com/example-owner/app/pull/{pr_num}",
                                        "comments": [],
                                        "files": [{"path": "src/mod.py"}],
                                    }
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "comment"] and "--body" in cmd_list:
                            comments.append(cmd_list[cmd_list.index("--body") + 1])
                        if cmd_list[1:3] == ["pr", "edit"]:
                            edits.append(cmd_list)
                        return _ok("", cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return _runner

            # (1) Quota error rolls back pr_heal_attempts and records quota_retry_after
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=RuntimeError("RESOURCE_EXHAUSTED: code 429. Resets in 15m.")),
            ):
                r_q = autofix_worker.run_pr_self_heal(
                    repo, pr_number=93, mode="ci_fix", ci_summary="boom", runner=_make_runner(93)
                )
            self.assertEqual(r_q["state"], "quota_deferred")
            af_saved = json.loads(af_sp.read_text(encoding="utf-8"))
            self.assertEqual(af_saved["pr_heal_attempts"]["93"], 1)
            self.assertGreater(af_saved["quota_retry_after"]["93"], time.time())

            # (2) Budget exhaustion on ci_fix emits stale_ci escalation marker and adds auto:needs-human
            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                r_ex = autofix_worker.run_pr_self_heal(
                    repo, pr_number=94, mode="ci_fix", ci_summary="boom", runner=_make_runner(94)
                )
            self.assertEqual(r_ex["state"], "needs_human")
            self.assertEqual(r_ex["reason"], "heal_budget_exhausted")
            self.assertEqual(len(comments), 1)
            self.assertIn(
                auto_heal.render_escalation_marker(
                    "stale_ci", base_sha=origin_main_sha, sha=pr_sha, restore_label="review:needed"
                ),
                comments[0],
            )
            self.assertTrue(any("auto:needs-human" in e for e in edits))

    def test_reviewer_and_revision_infra_marker_vs_safety_violation_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            _git(repo, "checkout", "-b", "autofix/issue-88")
            (repo / "src/mod.py").write_text("VALUE = 88\n", encoding="utf-8")
            _git(repo, "add", "src/mod.py")
            _git(repo, "commit", "-m", "fix(#88)")
            pr_sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-88")
            _git(repo, "checkout", "main")
            dev_sha = "5" * 40

            rev_sp = reviewer_worker.state_paths(cfg)[1]
            af_sp = autofix_worker.state_paths(cfg)[1]
            rev_sp.parent.mkdir(parents=True, exist_ok=True)
            af_sp.parent.mkdir(parents=True, exist_ok=True)
            os.chmod(rev_sp.parent, 0o700)
            os.chmod(af_sp.parent, 0o700)

            active_label = ["review:needed"]
            comments: list[str] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 88,
                                        "title": "fix(#88)",
                                        "headRefName": "autofix/issue-88",
                                        "headRefOid": pr_sha,
                                        "labels": [{"name": active_label[0]}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/88",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [], "files": [{"path": "src/mod.py", "additions": 1, "deletions": 1}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"] and "--body" in cmd_list:
                        comments.append(cmd_list[cmd_list.index("--body") + 1])
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            # (1) reviewer_worker: non-SafetyViolation on final retry emits infra marker
            rev_sp.write_text(
                json.dumps({"infra_failures": {f"88:{pr_sha}": reviewer_worker.MAX_REVIEWER_INFRA_RETRIES - 1}}),
                encoding="utf-8",
            )
            os.chmod(rev_sp, 0o600)
            comments.clear()
            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker._invoke_phase", side_effect=RuntimeError("boom")),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=dev_sha),
            ):
                r_inf = reviewer_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(r_inf["state"], "failed")
            self.assertIn(
                auto_heal.render_escalation_marker("infra", dev_infra_sha=dev_sha, sha=pr_sha, restore_label="review:needed"),
                comments[-1],
            )

            # (2) reviewer_worker: SafetyViolation omits escalation marker
            comments.clear()
            with (
                patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.reviewer_worker._invoke_phase", side_effect=autofix_worker.SafetyViolation("guard_hit")),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=dev_sha),
            ):
                r_sv = reviewer_worker.run_once(repo, runner=fake_runner)
            self.assertEqual(r_sv["state"], "failed")
            self.assertNotIn("devkit-escalation:", comments[-1])

            # (3) run_pr_revision: non-SafetyViolation on final retry emits infra marker
            active_label[0] = "review:changes-requested"
            max_rev_attempts = max(2, 1 + max(0, int(cfg.autofix.max_fix_retries)))
            af_sp.write_text(
                json.dumps({"revision_attempts": {f"88:{pr_sha}": max_rev_attempts - 1}}),
                encoding="utf-8",
            )
            os.chmod(af_sp, 0o600)
            comments.clear()
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=RuntimeError("boom")),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=dev_sha),
            ):
                rev_inf = autofix_worker.run_pr_revision(repo, pr_override=88, runner=fake_runner)
            self.assertEqual(rev_inf["state"], "failed")
            self.assertIn(
                auto_heal.render_escalation_marker("infra", dev_infra_sha=dev_sha, sha=pr_sha, restore_label="review:changes-requested"),
                comments[-1],
            )

            # (4) run_pr_revision: SafetyViolation omits escalation marker
            comments.clear()
            with (
                patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"),
                patch("dev_infra.autofix_worker._invoke_phase", side_effect=autofix_worker.SafetyViolation("guard_hit")),
                patch("dev_infra.auto_heal.current_dev_infra_sha", return_value=dev_sha),
            ):
                rev_sv = autofix_worker.run_pr_revision(repo, pr_override=88, runner=fake_runner)
            self.assertEqual(rev_sv["state"], "failed")
            self.assertNotIn("devkit-escalation:", comments[-1])


if __name__ == "__main__":
    unittest.main()
