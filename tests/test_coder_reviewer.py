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

from dev_infra import autofix_worker, dispatcher, reviewer_worker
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
                        "tier1": ["python3", "-c", "print('ok')"],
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

            cmd_green = autofix_worker.build_agy_command(cfg, "green", "prompt")
            cmd_step = autofix_worker.build_agy_command(cfg, "green", "prompt", step_up=True)
            cmd_rev = autofix_worker.build_agy_command(cfg, "review", "prompt")
            cmd_arb = autofix_worker.build_agy_command(cfg, "arbiter", "prompt")
            self.assertIn("fast-coder", cmd_green)
            self.assertIn("flagship-model", cmd_step)
            self.assertIn("flagship-reviewer", cmd_rev)
            self.assertIn("flagship-arbiter", cmd_arb)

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
                        (Path(cwd) / "tests/test_mod.py").write_text("assert True  # red\n", encoding="utf-8")
                        return _ok(json.dumps({"status": "ok", "test_files": ["tests/test_mod.py"]}), cmd_list)
                    if "| green]" in prompt:
                        green_attempts += 1
                        assert cwd is not None
                        if green_attempts == 1:
                            # First attempt violates high-risk path to trigger max_fix_retries
                            (Path(cwd) / "configs").mkdir(exist_ok=True)
                            (Path(cwd) / "configs/bad.json").write_text("{}\n", encoding="utf-8")
                            return _ok(json.dumps({"status": "ok", "summary": "bad attempt"}), cmd_list)
                        bad = Path(cwd) / "configs/bad.json"
                        if bad.exists():
                            bad.unlink()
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


if __name__ == "__main__":
    unittest.main()
