"""Tests for specialized coder/reviewer workers, monotonic convergence, and dispatcher."""

from __future__ import annotations

from collections import namedtuple
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import autofix_worker, dispatcher, incidents, reviewer_worker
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
                cfg = load_project_config(repo)
                st = autofix_worker._read_state(autofix_worker.state_paths(cfg)[1])
                self.assertEqual(st["consecutive_failures"], attempt_idx)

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

    def test_run_main_ci_self_heal_idempotent_after_budget_exhaustion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cur_main = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            real_run = subprocess.run
            agy_mode = "noop"
            agy_calls = 0
            open_incidents: list[dict[str, object]] = []
            issue_creates: list[list[str]] = []
            issue_comments: list[str] = []

            def _flag_value(cmd_list: list[str], flag: str) -> str:
                if flag in cmd_list:
                    idx = cmd_list.index(flag)
                    if idx + 1 < len(cmd_list):
                        return cmd_list[idx + 1]
                return ""

            def runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                nonlocal agy_calls
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(json.dumps(open_incidents), cmd_list)
                    if cmd_list[1:3] == ["issue", "create"]:
                        issue_creates.append(cmd_list)
                        num = 102 + len(open_incidents)
                        url = f"https://github.com/example-owner/app/issues/{num}"
                        open_incidents.append(
                            {
                                "number": num,
                                "state": "OPEN",
                                "author": {"login": "incident-bot"},
                                "body": _flag_value(cmd_list, "--body"),
                                "url": url,
                                "labels": [{"name": "auto:design"}],
                            }
                        )
                        return _ok(f"{url}\n", cmd_list)
                    if cmd_list[1:3] == ["issue", "comment"]:
                        issue_comments.append(_flag_value(cmd_list, "--body"))
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "create"]:
                        return _ok("https://github.com/example-owner/app/pull/103\n", cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                if head == "agy":
                    agy_calls += 1
                    if agy_mode == "fix":
                        assert cwd is not None
                        (Path(cwd) / "tests/test_mod.py").write_text(
                            "assert True  # main fixed\n", encoding="utf-8"
                        )
                    return _ok(json.dumps({"status": "ok", "summary": "attempted fix"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.incidents.file_incident_issue", wraps=incidents.file_incident_issue) as mock_inc:
                mh1 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="601",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: broken",
                    gh_bin="gh",
                    runner=runner,
                )
                self.assertEqual(mh1["state"], "heal_failed")
                self.assertTrue(mh1["incident_filed"])

                mh2 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="602",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: broken",
                    gh_bin="gh",
                    runner=runner,
                )
                self.assertEqual(mh2["state"], "heal_failed")
                self.assertTrue(mh2["incident_filed"])

                mh3 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="603",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: broken",
                    gh_bin="gh",
                    runner=runner,
                )
                self.assertEqual(mh3["state"], "needs_human")
                self.assertEqual(mh3["reason"], "heal_budget_exhausted")
                self.assertTrue(mh3["incident_filed"])

                inc_calls_after = mock_inc.call_count
                comments_after = len(issue_comments)
                agy_after = agy_calls

                mh4 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="604",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: broken",
                    gh_bin="gh",
                    runner=runner,
                )
                mh5 = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="605",
                    workflow_name="CI",
                    failing_sha=cur_main,
                    ci_summary="FAIL: broken",
                    gh_bin="gh",
                    runner=runner,
                )
                self.assertEqual(mock_inc.call_count, inc_calls_after)
                self.assertEqual(len(issue_comments), comments_after)
                self.assertEqual(agy_calls, agy_after)
                self.assertTrue(
                    mh4.get("state") == "already_escalated" or mh4.get("reason") == "already_escalated",
                    msg=f"expected already_escalated, got {mh4}",
                )
                self.assertTrue(
                    mh5.get("state") == "already_escalated" or mh5.get("reason") == "already_escalated",
                    msg=f"expected already_escalated, got {mh5}",
                )

                # A new commit SHA should be eligible for a fresh repair attempt
                (repo / "src/mod.py").write_text("VALUE = 2\n", encoding="utf-8")
                _git(repo, "add", "src/mod.py")
                _git(repo, "commit", "-m", "fix: advance main")
                _git(repo, "push", "origin", "main")
                next_main = subprocess.run(
                    ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
                ).stdout.strip()
                agy_mode = "fix"
                mh_next = autofix_worker.run_main_ci_self_heal(
                    repo,
                    run_id="606",
                    workflow_name="CI",
                    failing_sha=next_main,
                    ci_summary="FAIL: next",
                    gh_bin="gh",
                    runner=runner,
                )
                self.assertEqual(mh_next["state"], "pr_opened")
                self.assertEqual(len(issue_creates), 1)

    def test_dispatcher_skips_exhausted_main_ci_heal_and_falls_through(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_path = repo / ".dev-infra.json"
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw_cfg["autofix"]["scout_enabled"] = True
            cfg_path.write_text(json.dumps(raw_cfg), encoding="utf-8")
            _git(repo, "add", ".dev-infra.json")
            _git(repo, "commit", "-m", "chore: enable scout")
            _git(repo, "push", "origin", "main")

            cur_main = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            real_run = subprocess.run
            open_prs: list[dict[str, object]] = []
            eligible_issues: list[dict[str, object]] = [
                {
                    "number": 42,
                    "state": "OPEN",
                    "title": "Fix widget",
                    "body": "",
                    "author": {"login": "owner1"},
                    "labels": [{"name": "auto:ready"}],
                }
            ]
            open_incidents: list[dict[str, object]] = []
            issue_comments: list[str] = []

            def _flag_value(cmd_list: list[str], flag: str) -> str:
                if flag in cmd_list:
                    idx = cmd_list.index(flag)
                    if idx + 1 < len(cmd_list):
                        return cmd_list[idx + 1]
                return ""

            def runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(json.dumps(open_prs), cmd_list)
                    if cmd_list[1:3] == ["run", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "databaseId": 650,
                                        "workflowName": "Tier 0 CI",
                                        "event": "push",
                                        "headSha": cur_main,
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "url": "https://github.com/example-owner/app/actions/runs/650",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["run", "view"]:
                        return _ok("FAIL: test_mod\nAssertionError: 1 != 2\n", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(json.dumps(open_incidents + eligible_issues), cmd_list)
                    if cmd_list[1:3] == ["issue", "create"]:
                        num = 110 + len(open_incidents)
                        url = f"https://github.com/example-owner/app/issues/{num}"
                        open_incidents.append(
                            {
                                "number": num,
                                "state": "OPEN",
                                "author": {"login": "incident-bot"},
                                "body": _flag_value(cmd_list, "--body"),
                                "url": url,
                                "labels": [{"name": "auto:design"}],
                            }
                        )
                        return _ok(f"{url}\n", cmd_list)
                    if cmd_list[1:3] == ["issue", "comment"]:
                        issue_comments.append(_flag_value(cmd_list, "--body"))
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                if head == "git" and cmd_list[:4] == ["git", "rev-parse", "--verify", "--quiet"]:
                    return _ok(f"{cur_main}\n", cmd_list)
                if head == "git" and "push" in cmd_list:
                    return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"status": "ok", "summary": "no changes"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            main_heal_spy_calls = 0

            def main_heal_spy(*args, **kwargs):
                nonlocal main_heal_spy_calls
                main_heal_spy_calls += 1
                return autofix_worker.run_main_ci_self_heal(*args, **kwargs)

            with patch("dev_infra.incidents.file_incident_issue", wraps=incidents.file_incident_issue) as mock_inc:
                dispatched_coder = False
                for _ in range(4):
                    res = dispatcher.run_once(
                        repo,
                        gh_bin="gh",
                        main_heal_fn=autofix_worker.run_main_ci_self_heal,
                        revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                        coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                        scout_fn=lambda *a, **kw: {"state": "scouted"},
                        runner=runner,
                    )
                    if res["dispatched"] == "coder":
                        dispatched_coder = True
                        break
                self.assertTrue(
                    dispatched_coder,
                    msg="expected dispatcher to fall through to coder after main_ci_heal budget exhaustion",
                )

                inc_calls_after = mock_inc.call_count
                comments_after = len(issue_comments)

                # Priority 3 (revision)
                open_prs[:] = [
                    {
                        "number": 51,
                        "headRefName": "autofix/issue-51",
                        "headRefOid": "deadbeef",
                        "labels": [{"name": "review:changes-requested"}],
                        "author": {"login": "owner1"},
                        "mergeStateStatus": "CLEAN",
                    }
                ]
                res_rev = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=main_heal_spy,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res_rev["dispatched"], "revision")
                self.assertEqual(res_rev["pr"], 51)
                self.assertEqual(main_heal_spy_calls, 0)
                self.assertEqual(mock_inc.call_count, inc_calls_after)
                self.assertEqual(len(issue_comments), comments_after)

                # Priority 5 (coder)
                open_prs.clear()
                res_coder = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=main_heal_spy,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res_coder["dispatched"], "coder")
                self.assertEqual(res_coder["issue"], 42)
                self.assertEqual(main_heal_spy_calls, 0)
                self.assertEqual(mock_inc.call_count, inc_calls_after)
                self.assertEqual(len(issue_comments), comments_after)

                # Priority 6 (scout)
                eligible_issues.clear()
                res_scout = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=main_heal_spy,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res_scout["dispatched"], "scout")
                self.assertEqual(main_heal_spy_calls, 0)
                self.assertEqual(mock_inc.call_count, inc_calls_after)
                self.assertEqual(len(issue_comments), comments_after)

    def test_dispatcher_skips_escalated_main_ci_heal_when_main_heal_fn_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, repo = self._setup_repo(Path(tmp).resolve())
            cfg_path = repo / ".dev-infra.json"
            raw_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            raw_cfg["autofix"]["scout_enabled"] = True
            cfg_path.write_text(json.dumps(raw_cfg), encoding="utf-8")
            _git(repo, "add", ".dev-infra.json")
            _git(repo, "commit", "-m", "chore: enable scout")
            _git(repo, "push", "origin", "main")

            cur_main = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()
            real_run = subprocess.run
            failing_sha = cur_main
            failing_run_id = 701
            open_prs: list[dict[str, object]] = [
                {
                    "number": 61,
                    "headRefName": "autofix/issue-61",
                    "headRefOid": "cafebabe",
                    "labels": [{"name": "review:changes-requested"}],
                    "author": {"login": "owner1"},
                    "mergeStateStatus": "CLEAN",
                }
            ]
            eligible_issues: list[dict[str, object]] = [
                {
                    "number": 62,
                    "state": "OPEN",
                    "title": "Fix gadget",
                    "body": "",
                    "author": {"login": "owner1"},
                    "labels": [{"name": "auto:ready"}],
                }
            ]
            open_incidents: list[dict[str, object]] = []
            issue_comments: list[str] = []

            def _flag_value(cmd_list: list[str], flag: str) -> str:
                if flag in cmd_list:
                    idx = cmd_list.index(flag)
                    if idx + 1 < len(cmd_list):
                        return cmd_list[idx + 1]
                return ""

            def runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(json.dumps(open_prs), cmd_list)
                    if cmd_list[1:3] == ["run", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "databaseId": failing_run_id,
                                        "workflowName": "Tier 0 CI",
                                        "event": "push",
                                        "headSha": failing_sha,
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "url": f"https://github.com/example-owner/app/actions/runs/{failing_run_id}",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["run", "view"]:
                        return _ok("FAIL: test_mod\nAssertionError: 1 != 2\n", cmd_list)
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(json.dumps(open_incidents + eligible_issues), cmd_list)
                    if cmd_list[1:3] == ["issue", "create"]:
                        num = 120 + len(open_incidents)
                        url = f"https://github.com/example-owner/app/issues/{num}"
                        open_incidents.append(
                            {
                                "number": num,
                                "state": "OPEN",
                                "author": {"login": "incident-bot"},
                                "body": _flag_value(cmd_list, "--body"),
                                "url": url,
                                "labels": [{"name": "auto:design"}],
                            }
                        )
                        return _ok(f"{url}\n", cmd_list)
                    if cmd_list[1:3] == ["issue", "comment"]:
                        issue_comments.append(_flag_value(cmd_list, "--body"))
                        return _ok("", cmd_list)
                    return _ok("", cmd_list)
                if head == "git" and cmd_list[:4] == ["git", "rev-parse", "--verify", "--quiet"]:
                    return _ok(f"{failing_sha}\n", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with patch("dev_infra.incidents.file_incident_issue", wraps=incidents.file_incident_issue) as mock_inc:
                # Tick 1: escalates via incident
                res1 = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=None,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res1["dispatched"], "main_ci_heal")
                self.assertEqual(mock_inc.call_count, 1)
                self.assertEqual(len(issue_comments), 0)

                # Tick 2: falls through to Priority 3 (revision)
                res2 = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=None,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res2["dispatched"], "revision")
                self.assertEqual(res2["pr"], 61)
                self.assertEqual(mock_inc.call_count, 1)
                self.assertEqual(len(issue_comments), 0)

                # Tick 3: falls through to Priority 5 (coder)
                open_prs.clear()
                res3 = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=None,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res3["dispatched"], "coder")
                self.assertEqual(res3["issue"], 62)
                self.assertEqual(mock_inc.call_count, 1)
                self.assertEqual(len(issue_comments), 0)

                # Tick 4: falls through to Priority 6 (scout)
                eligible_issues.clear()
                res4 = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=None,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res4["dispatched"], "scout")
                self.assertEqual(mock_inc.call_count, 1)
                self.assertEqual(len(issue_comments), 0)

                # Tick 5: main advances to a new SHA -> triggers Priority 2.5 again
                (repo / "src/mod.py").write_text("VALUE = 3\n", encoding="utf-8")
                _git(repo, "add", "src/mod.py")
                _git(repo, "commit", "-m", "fix: advance main again")
                _git(repo, "push", "origin", "main")
                failing_sha = subprocess.run(
                    ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
                ).stdout.strip()
                failing_run_id = 702
                res5 = dispatcher.run_once(
                    repo,
                    gh_bin="gh",
                    main_heal_fn=None,
                    revision_fn=lambda *a, **kw: {"state": "revised", "pr": kw["pr_override"]},
                    coder_fn=lambda *a, **kw: {"state": "pr_opened", "issue": kw["issue_override"]},
                    scout_fn=lambda *a, **kw: {"state": "scouted"},
                    runner=runner,
                )
                self.assertEqual(res5["dispatched"], "main_ci_heal")
                self.assertEqual(res5["head_sha"], failing_sha)
                self.assertEqual(mock_inc.call_count, 2)


if __name__ == "__main__":
    unittest.main()
