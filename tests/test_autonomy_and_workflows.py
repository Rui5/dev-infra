"""Tests for Design Reviewer, 1-Pass Technical Arbiter, Tier 3 Auto-Ship CI gate, and PR commands."""

from __future__ import annotations

from collections import namedtuple
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from dev_infra import autofix_worker, design_reviewer, reviewer_worker, smoke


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
        usage = namedtuple("usage", ["total", "used", "free"])(100 * 1024**3, 10 * 1024**3, 90 * 1024**3)
        for target, kwargs in (
            ("dev_infra.autofix_worker.shutil.disk_usage", {"return_value": usage}),
            ("dev_infra.autofix_worker._in_quiet_window", {"return_value": False}),
            ("dev_infra.reviewer_worker._in_quiet_window", {"return_value": False}),
        ):
            p = patch(target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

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

    def test_tier2_auto_ship_ci_gate_and_author_check(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = wf.read_text(encoding="utf-8")
        marker = (
            'TIER3_PR_JSON="$pr_json" TIER3_COMMENTS_JSON="$comments_json" '
            'HIGH_RISK_JSON="$HIGH_RISK_PATHS_JSON" TEST_PREFIXES_JSON="$TEST_PREFIXES_JSON" '
            "TIER3_MAX_LOC=\"$TIER3_MAX_LOC\" python3 - <<'PY'\n"
        )
        start = text.index(marker) + len(marker)
        end = text.index("\n          PY\n", start)
        snippet = textwrap.dedent(text[start:end])

        def eval_case(pr: dict, comments: list[dict], *, enable_t2: str = "true", enable_t3: str = "true", max_t2: int = 400, allowed_actor: str = "example-owner") -> tuple[int, str]:
            env = {
                **os.environ,
                "REPO_FULL": "example-owner/app",
                "BASE_BRANCH": "main",
                "TIER3_PR_JSON": json.dumps(pr),
                "TIER3_COMMENTS_JSON": json.dumps(comments),
                "HIGH_RISK_JSON": json.dumps(["AGENTS.md", "configs/"]),
                "TEST_PREFIXES_JSON": json.dumps(["tests/"]),
                "ENABLE_TIER2": enable_t2,
                "ENABLE_TIER3": enable_t3,
                "TIER2_MAX_LOC": str(max_t2),
                "TIER3_MAX_LOC": "200",
                "ALLOWED_ACTOR": allowed_actor,
            }
            proc = subprocess.run([sys.executable, "-c", snippet], env=env, capture_output=True, text=True)
            return proc.returncode, (proc.stdout + proc.stderr).strip()

        def t2_pr(**overrides) -> dict:
            pr = {
                "state": "OPEN",
                "baseRefName": "main",
                "headRefOid": "cafebabe1234",
                "headRepositoryOwner": {"login": "example-owner"},
                "headRepository": {"name": "app"},
                "labels": [{"name": "review:passed"}, {"name": "tier:2"}],
                "files": [{"path": "src/feat.py", "additions": 250, "deletions": 20}],
            }
            pr.update(overrides)
            return pr

        good_comment = [{"author": {"login": "example-owner"}, "body": "<!-- devkit-review-passed: sha=cafebabe1234 tier=2 round=1 -->"}]
        # Valid Tier 2 passes when enabled
        code, out = eval_case(t2_pr(), good_comment)
        self.assertEqual(code, 0, msg=out)
        self.assertIn("TIER2_OK", out)
        # Rejected when Tier 2 disabled
        self.assertNotEqual(eval_case(t2_pr(), good_comment, enable_t2="false")[0], 0)
        # Rejected when over 400 LOC
        self.assertNotEqual(eval_case(t2_pr(files=[{"path": "src/feat.py", "additions": 401, "deletions": 0}]), good_comment)[0], 0)
        # Rejected when high-risk path touched
        self.assertNotEqual(eval_case(t2_pr(files=[{"path": "configs/x.json", "additions": 2, "deletions": 0}]), good_comment)[0], 0)
        # Rejected when spoofed comment author
        spoof = [{"author": {"login": "evil-user"}, "body": "<!-- devkit-review-passed: sha=cafebabe1234 tier=2 round=1 -->"}]
        self.assertNotEqual(eval_case(t2_pr(), spoof)[0], 0)

    def test_design_child_slices_dedupe_and_secret_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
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
                        "paths": {"worktree_root": str(base / "app-work"), "data_root": str(base / "app-data")},
                        "autofix": {"design_auto_promote": True},
                    }
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "push", "-u", "origin", "main")

            created: list[list[str]] = []
            real_run = subprocess.run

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
                                    {"number": 1, "title": "Big feature", "body": "spec", "author": {"login": "owner1"}, "labels": [{"name": "auto:design"}], "state": "OPEN"},
                                    {"number": 2, "title": "Existing Slice", "body": "dup", "author": {"login": "owner1"}, "labels": [{"name": "auto:ready"}], "state": "OPEN"},
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "create"]:
                        created.append(cmd_list)
                        return _ok("https://github.com/example-owner/app/issues/30\n", cmd_list)
                    if cmd_list[1:3] in (["issue", "comment"], ["issue", "edit"]):
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"status": "ok", "title": "Design", "markdown": "# Plan\nAll good."}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            def fake_dr(repo_path, issue, md, **kw):
                return {
                    "verdict": "promote",
                    "summary": "split",
                    "child_slices": [
                        {"title": "Existing Slice", "body": "should be skipped"},
                        {"title": "Slice One", "body": "Acceptance criteria: ok"},
                    ],
                }

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res = autofix_worker.run_once(repo, design_reviewer_fn=fake_dr, runner=fake_runner)
            self.assertEqual(res["state"], "design_sliced")
            self.assertEqual(res["created_slices"], [30])
            self.assertEqual(len(created), 1)
            self.assertIn("Slice One", created[0])
            self.assertIn("auto:ready", created[0])

            # Secret in child slice must fail closed
            secret = "gh" + "p_" + "Z" * 24

            def bad_dr(repo_path, issue, md, **kw):
                return {"verdict": "promote", "child_slices": [{"title": "Bad", "body": f"tok={secret}"}]}

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res_bad = autofix_worker.run_once(repo, design_reviewer_fn=bad_dr, runner=fake_runner)
            self.assertEqual(res_bad["state"], "failed")
            self.assertIn("child_slice_content_unsafe", res_bad["error"])

    def test_arbiter_reviewer_waive_in_reviewer_and_revision(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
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
                        "paths": {"worktree_root": str(base / "app-work"), "data_root": str(base / "app-data")},
                        "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                        "autofix": {"tier2_auto_ship": True, "tier3_auto_ship": True, "max_stall_rounds": 1},
                    }
                ),
                encoding="utf-8",
            )
            (repo / "src").mkdir()
            (repo / "src/a.py").write_text("X = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            _git(repo, "push", "-u", "origin", "main")
            _git(repo, "checkout", "-b", "autofix/issue-5")
            (repo / "src/a.py").write_text("X = 2\n", encoding="utf-8")
            _git(repo, "add", "src/a.py")
            _git(repo, "commit", "-m", "fix(#5): update")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-5")
            _git(repo, "checkout", "main")

            prev_comment = reviewer_worker.render_review_state(
                {
                    "round": 1,
                    "last_reviewed_sha": "oldsha",
                    "open_findings": [{"id": "F1", "category": "spec_mismatch", "summary": "scope nit"}],
                    "resolved_history": [],
                    "reopened_counts": {},
                    "stall_rounds": 0,
                    "last_open_count": 1,
                }
            )
            rev_edits: list[list[str]] = []
            real_run = subprocess.run

            def fake_rev_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 5,
                                        "title": "fix(#5): update",
                                        "headRefName": "autofix/issue-5",
                                        "headRefOid": sha,
                                        "labels": [{"name": "review:needed"}],
                                        "author": {"login": "owner1"},
                                        "isDraft": True,
                                        "url": "https://github.com/example-owner/app/pull/5",
                                    }
                                ]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(json.dumps({"comments": [{"body": prev_comment}], "files": [{"path": "src/a.py", "additions": 1, "deletions": 1}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        rev_edits.append(cmd_list)
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"checklist_updates": {"F1": "still_open"}, "new_regressions": [], "summary": "still open"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            waive_arb = lambda *a, **kw: {"resolution": "reviewer_waive", "directive": "out of scope", "owner_question": "", "options": []}
            with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                res_r = reviewer_worker.run_once(repo, arbiter_fn=waive_arb, runner=fake_rev_runner)
            self.assertEqual(res_r["state"], "review_passed")
            self.assertEqual(res_r["tier"], 3)
            self.assertTrue(any("tier:3" in c for c in rev_edits))
            self.assertTrue(any("review:passed" in c for c in rev_edits))

            # Also verify run_pr_revision honors reviewer_waive without escalating to needs_human
            cod_edits: list[list[str]] = []

            def fake_cod_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return _ok(
                            json.dumps(
                                [
                                    {
                                        "number": 5,
                                        "title": "fix(#5): update",
                                        "headRefName": "autofix/issue-5",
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
                        return _ok(json.dumps({"comments": [{"body": prev_comment}]}), cmd_list)
                    if cmd_list[1:3] == ["pr", "edit"]:
                        cod_edits.append(cmd_list)
                        return _ok("", cmd_list)
                    if cmd_list[1:3] == ["pr", "comment"]:
                        return _ok("", cmd_list)
                if head == "agy":
                    return _ok(json.dumps({"status": "disputed", "responses": [{"id": "F1", "resolution": "disputed", "detail": "out of scope"}], "summary": "dispute"}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.autofix_worker.resolve_gh_bin", return_value="gh"):
                res_c = autofix_worker.run_pr_revision(repo, arbiter_fn=waive_arb, runner=fake_cod_runner)
            self.assertEqual(res_c["state"], "arbiter_waived")
            self.assertTrue(any("review:needed" in c for c in cod_edits))
            self.assertFalse(any("auto:needs-human" in c for c in cod_edits))

    def test_reusable_pr_commands_workflow_owner_gated(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-commands.yml"
        self.assertTrue(wf.is_file())
        text = wf.read_text(encoding="utf-8")
        self.assertIn("github.actor == inputs.allowed_actor", text)
        self.assertIn("/revise", text)
        self.assertIn("/approve-design", text)
        self.assertIn("review:changes-requested", text)
        self.assertIn("auto:ready", text)

    def test_smoke_command_only_skips_health_url(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "svc", "ops": {"health_url": "http://127.0.0.1:9/health"}}),
                encoding="utf-8",
            )

            def fail_prober(url: str, timeout: float) -> tuple[bool, str]:
                raise AssertionError(f"health_url must not be probed in command-only mode: {url}")

            res = smoke.run_smoke(repo, command_only=True, prober=fail_prober)
            self.assertEqual(
                res,
                {
                    "ok": True,
                    "mode": "unconfigured",
                    "duration_ms": 0,
                    "detail": "no verify.smoke configured (command-only)",
                },
            )

            probed: list[str] = []

            def rec_prober(url: str, timeout: float) -> tuple[bool, str]:
                probed.append(url)
                return True, "ok"

            normal = smoke.run_smoke(repo, command_only=False, prober=rec_prober)
            self.assertTrue(normal["ok"])
            self.assertEqual(normal["mode"], "health_url")
            self.assertEqual(probed, ["http://127.0.0.1:9/health"])

            from io import StringIO
            from contextlib import redirect_stdout

            buf = StringIO()
            with redirect_stdout(buf):
                rc = smoke.main(["--repo", str(repo), "--command-only", "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["detail"], "no verify.smoke configured (command-only)")

    def test_reusable_tier0_and_roadmap_workflows_smoke_and_infra_token(self) -> None:
        wf_dir = Path(__file__).resolve().parents[1] / ".github/workflows"
        tier0 = (wf_dir / "reusable-tier0-ci.yml").read_text(encoding="utf-8")
        roadmap = (wf_dir / "reusable-roadmap-sync.yml").read_text(encoding="utf-8")

        for name, text in (("reusable-tier0-ci.yml", tier0), ("reusable-roadmap-sync.yml", roadmap)):
            self.assertIn("secrets:\n      infra_token:\n        required: false", text, msg=name)
            self.assertIn("token: ${{ secrets.infra_token || github.token }}", text, msg=name)

        self.assertIn("python3 .dev-infra-tools/bin/devkit smoke --repo . --command-only", tier0)
        verify_idx = tier0.index("Run verification command")
        smoke_idx = tier0.index("devkit smoke --repo . --command-only")
        self.assertGreater(smoke_idx, verify_idx)
        self.assertIn('export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"', tier0[verify_idx:])

    def test_reusable_pr_auto_merge_behind_deadlock_handling(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = wf.read_text(encoding="utf-8")
        self.assertIn("secrets:\n      automation_token:\n        required: false", text)
        self.assertIn("GH_TOKEN: ${{ secrets.automation_token || secrets.GITHUB_TOKEN }}", text)
        self.assertIn("HAS_AUTOMATION_TOKEN: ${{ secrets.automation_token != '' }}", text)

        run_marker = "        run: |\n"
        script = textwrap.dedent(text[text.index(run_marker) + len(run_marker) :])
        syntax = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, msg=syntax.stderr)

        def run_scenario(
            *,
            has_token: str,
            merge_rc: int,
            new_runs: list[dict],
            merge_state: str = "BEHIND",
            check_conclusion: str = "success",
            labels: Sequence[dict] = (),
            files: Sequence[dict] = (),
        ) -> tuple[int, list[str]]:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                bin_dir = base / "bin"
                bin_dir.mkdir()
                log_file = base / "gh.log"
                state_file = base / "state.txt"
                state_file.write_text("0", encoding="utf-8")
                gh_stub = bin_dir / "gh"
                gh_stub.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "with open(os.environ['FAKE_GH_LOG'], 'a', encoding='utf-8') as f:\n"
                    "    f.write(' '.join(a.replace('\\n', ' ') for a in args) + '\\n')\n"
                    "if args[:2] == ['pr', 'view']:\n"
                    "    if '--jq' in args:\n"
                    "        print('newsha999')\n"
                    "    else:\n"
                    "        n = int(open(os.environ['FAKE_STATE']).read())\n"
                    "        open(os.environ['FAKE_STATE'], 'w').write(str(n + 1))\n"
                    "        print(json.dumps({\n"
                    "            'state': 'OPEN',\n"
                    "            'isDraft': False,\n"
                    "            'baseRefName': 'main',\n"
                    "            'headRefOid': 'oldsha111' if n == 0 else 'newsha999',\n"
                    "            'headRefName': 'feat/x',\n"
                    "            'headRepository': {'name': 'app'},\n"
                    "            'headRepositoryOwner': {'login': 'example-owner'},\n"
                    "            'mergeStateStatus': os.environ['FAKE_MERGE_STATE'] if n == 0 else 'CLEAN',\n"
                    "            'files': json.loads(os.environ['FAKE_FILES']),\n"
                    "            'labels': json.loads(os.environ['FAKE_LABELS']),\n"
                    "        }))\n"
                    "    sys.exit(0)\n"
                    "if args[0] == 'api':\n"
                    "    url = next(a for a in args if a.startswith('repos/'))\n"
                    "    if 'update-branch' in url:\n"
                    "        sys.exit(0)\n"
                    "    if 'oldsha111/check-runs' in url:\n"
                    "        print(json.dumps({'check_runs': [{'id': 1, 'name': 'tier0-ci', 'status': 'completed', 'conclusion': os.environ['FAKE_CHECK_CONCLUSION']}]}))\n"
                    "        sys.exit(0)\n"
                    "    if 'newsha999/check-runs' in url:\n"
                    "        print(json.dumps({'check_runs': json.loads(os.environ['FAKE_NEW_RUNS'])}))\n"
                    "        sys.exit(0)\n"
                    "if args[:2] == ['pr', 'merge']:\n"
                    "    sys.exit(int(os.environ['FAKE_MERGE_RC']))\n"
                    "if args[:2] in (['pr', 'comment'], ['pr', 'edit']):\n"
                    "    sys.exit(0)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                os.chmod(gh_stub, 0o755)
                sleep_stub = bin_dir / "sleep"
                sleep_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(sleep_stub, 0o755)
                env = {
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "FAKE_GH_LOG": str(log_file),
                    "FAKE_STATE": str(state_file),
                    "FAKE_MERGE_RC": str(merge_rc),
                    "FAKE_MERGE_STATE": merge_state,
                    "FAKE_CHECK_CONCLUSION": check_conclusion,
                    "FAKE_LABELS": json.dumps(list(labels)),
                    "FAKE_FILES": json.dumps(list(files)),
                    "FAKE_NEW_RUNS": json.dumps(new_runs),
                    "NEVER_AUTO_SHIP_JSON": "[]",
                    "TEST_PREFIXES_JSON": '["tests/"]',
                    "EVENT_NAME": "issue_comment",
                    "COMMENT_BODY": "/ship",
                    "PR_NUMBER": "42",
                    "REPO_FULL": "example-owner/app",
                    "BASE_BRANCH": "main",
                    "REQUIRED_CHECK": "tier0-ci",
                    "ROADMAP_PATH": "docs/ROADMAP.md",
                    "ROADMAP_WORKFLOW": "",
                    "HAS_AUTOMATION_TOKEN": has_token,
                }
                proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)
                calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.is_file() else []
                return proc.returncode, calls

        # (a) No automation token, CI already green, direct merge succeeds -> skip update-branch
        rc_a, calls_a = run_scenario(has_token="false", merge_rc=0, new_runs=[])
        self.assertEqual(rc_a, 0)
        self.assertTrue(any("pr merge 42" in c for c in calls_a))
        self.assertFalse(any("update-branch" in c for c in calls_a))

        # (b) No automation token, direct merge fails (strict up-to-date), no check-runs spawn -> fail loud (exit 1)
        rc_b, calls_b = run_scenario(has_token="false", merge_rc=1, new_runs=[])
        self.assertNotEqual(rc_b, 0)
        self.assertTrue(any("update-branch" in c for c in calls_b))
        comment_calls = [c for c in calls_b if c.startswith("pr comment 42")]
        self.assertEqual(len(comment_calls), 1)
        self.assertIn("GITHUB_TOKEN", comment_calls[0])
        self.assertIn("devkit dispatch", comment_calls[0])
        self.assertIn("automation_token", comment_calls[0])

        # (c) Automation token present -> update-branch directly, waits for new check-run, merges
        rc_c, calls_c = run_scenario(
            has_token="true",
            merge_rc=0,
            new_runs=[{"id": 2, "name": "tier0-ci", "status": "completed", "conclusion": "success"}],
        )
        self.assertEqual(rc_c, 0)
        self.assertTrue(any("update-branch" in c for c in calls_c))
        self.assertLess(
            next(i for i, c in enumerate(calls_c) if "update-branch" in c),
            next(i for i, c in enumerate(calls_c) if "pr merge 42" in c),
        )

        # (d) DIRTY on normal PR -> defer comment, exit 0, never strip auto:needs-human, no merge
        rc_d, calls_d = run_scenario(has_token="false", merge_rc=0, new_runs=[], merge_state="DIRTY")
        self.assertEqual(rc_d, 0)
        self.assertFalse(any("pr merge 42" in c for c in calls_d))
        self.assertFalse(any("remove-label auto:needs-human" in c for c in calls_d))
        comments_d = [c for c in calls_d if c.startswith("pr comment 42")]
        self.assertEqual(len(comments_d), 1)
        self.assertIn("devkit-auto-merge-deferred: reason=dirty", comments_d[0])

        # (e) DIRTY on PR with auto:needs-human -> fail loud (exit 1), never strip label
        rc_e, calls_e = run_scenario(
            has_token="false",
            merge_rc=0,
            new_runs=[],
            merge_state="DIRTY",
            labels=[{"name": "auto:needs-human"}],
        )
        self.assertNotEqual(rc_e, 0)
        self.assertFalse(any("pr merge 42" in c for c in calls_e))
        self.assertFalse(any("remove-label auto:needs-human" in c for c in calls_e))
        comments_e = [c for c in calls_e if c.startswith("pr comment 42")]
        self.assertEqual(len(comments_e), 1)
        self.assertIn("human attention required", comments_e[0])

        # (f) DIRTY on PR touching sensitive code -> fail loud (exit 1)
        rc_f, calls_f = run_scenario(
            has_token="false",
            merge_rc=0,
            new_runs=[],
            merge_state="DIRTY",
            files=[{"path": "src/app/auth.py"}],
        )
        self.assertNotEqual(rc_f, 0)
        self.assertFalse(any("pr merge 42" in c for c in calls_f))
        comments_f = [c for c in calls_f if c.startswith("pr comment 42")]
        self.assertEqual(len(comments_f), 1)
        self.assertIn("human attention required", comments_f[0])

        # (g) check_failed: normal PR defers (exit 0); auto:needs-human PR fails loud (exit 1)
        rc_g_norm, calls_g_norm = run_scenario(
            has_token="false",
            merge_rc=0,
            new_runs=[],
            merge_state="UNSTABLE",
            check_conclusion="failure",
        )
        self.assertEqual(rc_g_norm, 0)
        self.assertFalse(any("pr merge 42" in c for c in calls_g_norm))
        comments_gn = [c for c in calls_g_norm if c.startswith("pr comment 42")]
        self.assertEqual(len(comments_gn), 1)
        self.assertIn("devkit-auto-merge-deferred: reason=check_failed", comments_gn[0])

        rc_g_hum, calls_g_hum = run_scenario(
            has_token="false",
            merge_rc=0,
            new_runs=[],
            merge_state="UNSTABLE",
            check_conclusion="failure",
            labels=[{"name": "auto:needs-human"}],
        )
        self.assertNotEqual(rc_g_hum, 0)
        self.assertFalse(any("pr merge 42" in c for c in calls_g_hum))
        comments_gh = [c for c in calls_g_hum if c.startswith("pr comment 42")]
        self.assertEqual(len(comments_gh), 1)
        self.assertIn("human attention required", comments_gh[0])

        # Timeout branch must still fail loud with exit 1
        timeout_marker = "Auto-merge timed out waiting for required check"
        t_idx = text.index(timeout_marker)
        self.assertIn("exit 1", text[t_idx : t_idx + 220])

    def test_reusable_roadmap_sync_allows_bot_workflow_dispatch_only(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-roadmap-sync.yml"
        text = wf.read_text(encoding="utf-8")
        marker = "    if: >-\n"
        start = text.index(marker) + len(marker)
        end = text.index("\n    env:\n", start)
        expr = " ".join(line.strip() for line in text[start:end].splitlines())
        self.assertIn(
            "github.event_name == 'workflow_dispatch' && (github.actor == inputs.allowed_actor || github.actor == 'github-actions[bot]')",
            expr,
        )
        # Convert the GitHub Actions expression subset into Python to verify all event/actor combinations.
        py_expr = (
            expr.replace("&&", " and ")
            .replace("||", " or ")
            .replace("!", " not ")
            .replace("null", "None")
            .replace("contains(github.event.head_commit.message, '[roadmap-sync]')", "('[roadmap-sync]' in msg)")
            .replace("github.event_name", "event_name")
            .replace("github.actor", "actor")
            .replace("inputs.allowed_actor", "allowed_actor")
            .replace("github.event.action", "action")
            .replace("github.event.label.name", "label_name")
            .replace("github.event.changes.title", "changes_title")
            .replace(" not =", "!=")
        )

        def eval_if(
            *,
            event_name: str,
            actor: str,
            allowed_actor: str = "owner1",
            msg: str = "feat: ship",
            action: str = "opened",
            label_name: str = "",
            changes_title: str | None = "new title",
        ) -> bool:
            return bool(eval(py_expr, {"__builtins__": {}}, locals()))

        self.assertTrue(eval_if(event_name="workflow_dispatch", actor="owner1"))
        self.assertTrue(eval_if(event_name="workflow_dispatch", actor="github-actions[bot]"))
        self.assertFalse(eval_if(event_name="workflow_dispatch", actor="stranger"))
        self.assertFalse(eval_if(event_name="push", actor="github-actions[bot]"))
        self.assertFalse(eval_if(event_name="push", actor="owner1", msg="docs: sync [roadmap-sync]"))
        self.assertTrue(eval_if(event_name="push", actor="owner1", msg="feat: normal push"))
        self.assertFalse(eval_if(event_name="issues", actor="github-actions[bot]"))
        self.assertTrue(eval_if(event_name="issues", actor="owner1", action="opened"))
        self.assertFalse(
            eval_if(event_name="issues", actor="owner1", action="labeled", label_name="auto:in-progress")
        )
        self.assertFalse(eval_if(event_name="issues", actor="owner1", action="edited", changes_title=None))

    def test_reusable_pr_auto_merge_accepts_multiline_ship_comment_only(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = wf.read_text(encoding="utf-8")
        marker = '          if [[ "$EVENT_NAME" == "issue_comment" ]]; then\n'
        start = text.index(marker)
        end = text.index("\n          fi\n", start) + len("\n          fi\n")
        snippet = text[start:end] + '\necho "PROCEED"\n'

        def run_filter(body: str) -> str:
            proc = subprocess.run(
                ["bash", "-c", f"set -euo pipefail\n{snippet}"],
                env={**os.environ, "EVENT_NAME": "issue_comment", "COMMENT_BODY": body},
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            return proc.stdout.strip()

        self.assertEqual(run_filter("/ship"), "PROCEED")
        self.assertEqual(run_filter("/approve"), "PROCEED")
        self.assertEqual(
            run_filter("/ship\n\nAuto-reship after safe self-heal (`clean_rebase_after_approval`)."),
            "PROCEED",
        )
        self.assertEqual(run_filter("\n  /SHIP  \n\nextra context"), "PROCEED")
        for ignored in ("do not /ship", "/approve-design", "/ship later", ""):
            self.assertEqual(run_filter(ignored), "Ignoring non-ship PR comment.", msg=f"body={ignored!r}")

    def test_reusable_pr_auto_merge_pull_request_non_autoship_noop_and_tamper_gate(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = wf.read_text(encoding="utf-8")
        run_marker = "        run: |\n"
        script = textwrap.dedent(text[text.index(run_marker) + len(run_marker) :])
        syntax = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
        self.assertEqual(syntax.returncode, 0, msg=syntax.stderr)

        def run_pr_event(
            *,
            labels_seq: list[list[dict]],
            comments: list[dict] = (),
            enable_t1: str = "true",
            enable_t2: str = "true",
            enable_t3: str = "true",
            files: list[dict] = (),
            pr_state: str = "OPEN",
            event_name: str = "pull_request",
            comment_body: str = "",
            post_merge_workflow: str = "",
            head_owner: str = "example-owner",
        ) -> tuple[int, str, list[str]]:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp).resolve()
                bin_dir = base / "bin"
                bin_dir.mkdir()
                log_file = base / "gh.log"
                state_file = base / "state.txt"
                state_file.write_text("0", encoding="utf-8")
                gh_stub = bin_dir / "gh"
                gh_stub.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "args = sys.argv[1:]\n"
                    "with open(os.environ['FAKE_GH_LOG'], 'a', encoding='utf-8') as f:\n"
                    "    f.write(' '.join(a.replace('\\n', ' ') for a in args) + '\\n')\n"
                    "if args[:2] == ['pr', 'view']:\n"
                    "    if '--json' in args and args[args.index('--json') + 1] == 'comments':\n"
                    "        print(json.dumps({'comments': json.loads(os.environ['FAKE_COMMENTS'])}))\n"
                    "        sys.exit(0)\n"
                    "    seq = json.loads(os.environ['FAKE_LABELS_SEQ'])\n"
                    "    n = int(open(os.environ['FAKE_STATE']).read())\n"
                    "    open(os.environ['FAKE_STATE'], 'w').write(str(n + 1))\n"
                    "    labels = seq[min(n, len(seq) - 1)]\n"
                    "    print(json.dumps({\n"
                    "        'state': os.environ['FAKE_PR_STATE'],\n"
                    "        'isDraft': False,\n"
                    "        'baseRefName': 'main',\n"
                    "        'headRefOid': 'cafebabe1234',\n"
                    "        'headRefName': 'feat/x',\n"
                    "        'headRepository': {'name': 'app'},\n"
                    "        'headRepositoryOwner': {'login': os.environ['FAKE_HEAD_OWNER']},\n"
                    "        'mergeStateStatus': 'CLEAN',\n"
                    "        'files': json.loads(os.environ['FAKE_FILES']),\n"
                    "        'labels': labels,\n"
                    "    }))\n"
                    "    sys.exit(0)\n"
                    "if args[0] == 'api':\n"
                    "    print(json.dumps({'check_runs': [{'id': 1, 'name': 'tier0-ci', 'status': 'completed', 'conclusion': 'success'}]}))\n"
                    "    sys.exit(0)\n"
                    "sys.exit(0)\n",
                    encoding="utf-8",
                )
                os.chmod(gh_stub, 0o755)
                sleep_stub = bin_dir / "sleep"
                sleep_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                os.chmod(sleep_stub, 0o755)
                env = {
                    **os.environ,
                    "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "FAKE_GH_LOG": str(log_file),
                    "FAKE_STATE": str(state_file),
                    "FAKE_LABELS_SEQ": json.dumps(labels_seq),
                    "FAKE_COMMENTS": json.dumps(list(comments)),
                    "FAKE_FILES": json.dumps(list(files)),
                    "FAKE_PR_STATE": pr_state,
                    "FAKE_HEAD_OWNER": head_owner,
                    "HIGH_RISK_PATHS_JSON": json.dumps(["AGENTS.md", "configs/"]),
                    "NEVER_AUTO_SHIP_JSON": "[]",
                    "TEST_PREFIXES_JSON": json.dumps(["tests/"]),
                    "ENABLE_TIER1_SAFE": enable_t1,
                    "ENABLE_TIER2": enable_t2,
                    "ENABLE_TIER3": enable_t3,
                    "TIER1_WAIVER_MAX_LOC": "1500",
                    "TIER2_MAX_LOC": "600",
                    "TIER3_MAX_LOC": "300",
                    "ALLOWED_ACTOR": "example-owner",
                    "EVENT_NAME": event_name,
                    "COMMENT_BODY": comment_body,
                    "PR_NUMBER": "42",
                    "REPO_FULL": "example-owner/app",
                    "BASE_BRANCH": "main",
                    "REQUIRED_CHECK": "tier0-ci",
                    "ROADMAP_PATH": "docs/ROADMAP.md",
                    "ROADMAP_WORKFLOW": "",
                    "POST_MERGE_WORKFLOW": post_merge_workflow,
                    "HAS_AUTOMATION_TOKEN": "false",
                }
                proc = subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True, timeout=15)
                calls = log_file.read_text(encoding="utf-8").splitlines() if log_file.is_file() else []
                return proc.returncode, proc.stdout + proc.stderr, calls

        # 1. Tier 1 require_human (review:passed only) -> clean no-op exit 0 after retry
        rc1, out1, calls1 = run_pr_event(labels_seq=[[{"name": "review:passed"}]])
        self.assertEqual(rc1, 0, msg=out1)
        self.assertIn("Skipping auto-merge", out1)
        self.assertEqual(sum(1 for c in calls1 if c.startswith("pr view 42") and "--json comments" not in c), 2)
        self.assertFalse(any(c.startswith(("pr ready", "pr merge")) for c in calls1))

        # 2. Disabled tier label (tier:2 when only tier:3 enabled) -> clean no-op exit 0
        rc2, out2, calls2 = run_pr_event(
            labels_seq=[[{"name": "review:passed"}, {"name": "tier:2"}]],
            enable_t1="false",
            enable_t2="false",
            enable_t3="true",
        )
        self.assertEqual(rc2, 0, msg=out2)
        self.assertIn("Skipping auto-merge", out2)
        self.assertFalse(any(c.startswith(("pr ready", "pr merge")) for c in calls2))

        # 3. Label propagation race recovery (tier:3 appears on retry) -> merges and dispatches post_merge_workflow
        rc3, out3, calls3 = run_pr_event(
            labels_seq=[
                [{"name": "review:passed"}],
                [{"name": "review:passed"}, {"name": "tier:3"}],
            ],
            comments=[
                {
                    "author": {"login": "example-owner"},
                    "body": "<!-- devkit-review-passed: sha=cafebabe1234 tier=3 round=1 -->",
                }
            ],
            files=[{"path": "src/a.py", "additions": 5, "deletions": 1}],
            post_merge_workflow="float-v1-tag.yml",
        )
        self.assertEqual(rc3, 0, msg=out3)
        self.assertTrue(any(c.startswith("pr merge 42") for c in calls3), msg=str(calls3))
        self.assertIn("workflow run float-v1-tag.yml --repo example-owner/app --ref main", calls3)

        # 4. Tamper-resistance preserved: forbidden label on tier:3 fails closed
        rc4, out4, calls4 = run_pr_event(
            labels_seq=[[{"name": "review:passed"}, {"name": "tier:3"}, {"name": "risk:high"}]],
            enable_t3="true",
        )
        self.assertNotEqual(rc4, 0)
        self.assertIn("Forbidden label present: risk:high", out4)
        self.assertFalse(any(c.startswith("pr merge") for c in calls4))

        # 5. Tamper-resistance preserved: missing marker on tier:1-safe fails closed
        rc5, out5, calls5 = run_pr_event(
            labels_seq=[[{"name": "review:passed"}, {"name": "tier:1-safe"}]],
            comments=[],
            enable_t1="true",
        )
        self.assertNotEqual(rc5, 0)
        self.assertIn("Missing matching devkit-review-passed marker", out5)
        self.assertFalse(any(c.startswith("pr merge") for c in calls5))

        # 6. Already-MERGED PR exits 0 cleanly on both pull_request and /ship issue_comment
        rc6, out6, calls6 = run_pr_event(labels_seq=[[{"name": "review:passed"}, {"name": "tier:3"}]], pr_state="MERGED")
        self.assertEqual(rc6, 0, msg=out6)
        self.assertIn("already MERGED", out6)
        self.assertFalse(any(c.startswith("pr merge") for c in calls6))

        rc7, out7, calls7 = run_pr_event(
            labels_seq=[[{"name": "review:passed"}]],
            pr_state="MERGED",
            event_name="issue_comment",
            comment_body="/ship",
        )
        self.assertEqual(rc7, 0, msg=out7)
        self.assertIn("already MERGED", out7)
        self.assertFalse(any(c.startswith("pr merge") for c in calls7))

        # 7. Missing review:passed on pull_request event exits 0 cleanly
        rc8, out8, calls8 = run_pr_event(labels_seq=[[{"name": "tier:3"}]])
        self.assertEqual(rc8, 0, msg=out8)
        self.assertIn("no longer has review:passed", out8)
        self.assertFalse(any(c.startswith("pr merge") for c in calls8))

        # 8. Tamper-resistance preserved: fork PR fails closed
        rc9, out9, calls9 = run_pr_event(
            labels_seq=[[{"name": "review:passed"}, {"name": "tier:3"}]],
            head_owner="attacker",
        )
        self.assertNotEqual(rc9, 0)
        self.assertIn("Refusing fork PR", out9)
        self.assertFalse(any(c.startswith("pr merge") for c in calls9))


if __name__ == "__main__":
    unittest.main()
