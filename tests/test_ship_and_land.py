"""Tests for ship_pr and land_branch workflows using temporary git repos."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

from dev_infra.land_branch import land_branch
from dev_infra.ship_pr import ship_pr


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class ShipAndLandTests(unittest.TestCase):
    def _setup_repo(self, base: Path) -> tuple[Path, Path]:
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
                    "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                    "high_risk_paths": ["configs/"],
                }
            ),
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        wt = base / "app-work/feat-x"
        wt.parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "worktree", "add", str(wt), "-b", "feat/x")
        (wt / "hello.txt").write_text("hello synthetic\n", encoding="utf-8")
        _git(wt, "add", "hello.txt")
        _git(wt, "commit", "-m", "feat: add hello")
        return repo.resolve(), wt.resolve()

    def test_ship_pr_dry_run_and_rejects_primary_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._setup_repo(Path(tmp))
            with self.assertRaises(ValueError):
                ship_pr(repo, dry_run=True, no_fetch=True)

            summary = ship_pr(wt, ship=True, dry_run=True, no_fetch=True)
            self.assertEqual(summary["branch"], "feat/x")
            self.assertEqual(summary["ahead"], 1)
            self.assertEqual(summary["changed_files"], ["hello.txt"])
            self.assertEqual(summary["high_risk_files"], [])
            self.assertEqual(summary["non_test_loc"], 1)

    def test_ship_pr_for_review_handoff_and_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = self._setup_repo(Path(tmp))

            with self.assertRaises(ValueError):
                ship_pr(wt, ship=True, for_review=True, dry_run=True, no_fetch=True)
            with self.assertRaises(ValueError):
                ship_pr(wt, for_review=True, verify_tier="none", no_fetch=True)

            preview = ship_pr(wt, for_review=True, dry_run=True, no_fetch=True)
            self.assertTrue(preview["for_review"])
            self.assertFalse(preview["ship_requested"])
            self.assertEqual(preview["non_test_loc"], 1)
            self.assertIn("tier2_max_non_test_loc", preview)
            self.assertIn("tier1_waiver_max_non_test_loc", preview)

            def _make_fake_runner(existing_prs: list[dict]):
                calls: list[list[str]] = []
                real_run = subprocess.run

                def fake(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    calls.append(cmd_list)
                    head = Path(cmd_list[0]).name
                    if head == "git" and len(cmd_list) > 1 and cmd_list[1] == "push":
                        return subprocess.CompletedProcess(cmd_list, 0, "", "")
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return subprocess.CompletedProcess(cmd_list, 0, json.dumps(existing_prs), "")
                        if cmd_list[1:3] == ["pr", "create"]:
                            return subprocess.CompletedProcess(cmd_list, 0, "https://github.com/example-owner/app/pull/42\n", "")
                        if cmd_list[1:3] == ["pr", "edit"]:
                            return subprocess.CompletedProcess(cmd_list, 0, "", "")
                        if cmd_list[1:3] == ["pr", "comment"]:
                            return subprocess.CompletedProcess(cmd_list, 0, "", "")
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

                return fake, calls

            # New PR -> --draft + --add-label review:needed, no /ship
            runner_new, calls_new = _make_fake_runner([])
            res_new = ship_pr(wt, for_review=True, no_fetch=True, gh_bin="gh", runner=runner_new)
            self.assertTrue(res_new["review_handoff"])
            self.assertTrue(res_new["review_label_added"])
            self.assertTrue(res_new["draft"])
            self.assertEqual(res_new["pr_number"], 42)
            create_calls = [c for c in calls_new if c[:3] == ["gh", "pr", "create"]]
            self.assertEqual(len(create_calls), 1)
            self.assertIn("--draft", create_calls[0])
            edit_calls = [c for c in calls_new if c[:3] == ["gh", "pr", "edit"]]
            self.assertEqual(len(edit_calls), 1)
            self.assertIn("review:needed", edit_calls[0])
            self.assertNotIn("--remove-label", edit_calls[0])
            self.assertFalse(any(c[:3] == ["gh", "pr", "comment"] for c in calls_new))

            # Existing PR with review:changes-requested & auto:needs-human -> remove only changes-requested
            existing = [
                {
                    "number": 42,
                    "url": "https://github.com/example-owner/app/pull/42",
                    "labels": [{"name": "review:changes-requested"}, {"name": "auto:needs-human"}],
                }
            ]
            runner_ex, calls_ex = _make_fake_runner(existing)
            res_ex = ship_pr(wt, for_review=True, no_fetch=True, gh_bin="gh", runner=runner_ex)
            self.assertFalse(res_ex["draft"])
            self.assertFalse(any(c[:3] == ["gh", "pr", "create"] for c in calls_ex))
            edit_ex = [c for c in calls_ex if c[:3] == ["gh", "pr", "edit"]]
            self.assertEqual(len(edit_ex), 1)
            self.assertIn("review:needed", edit_ex[0])
            self.assertIn("review:changes-requested", edit_ex[0])
            self.assertNotIn("auto:needs-human", edit_ex[0])
            self.assertFalse(any(c[:3] == ["gh", "pr", "comment"] for c in calls_ex))

    def test_ship_pr_runs_hermetic_verify_and_smoke_before_push(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._setup_repo(Path(tmp))
            # (a) Verify receives hermetic git env and blocks push when a commit omits user.name/email
            cfg_obj = {
                "project": "app",
                "repo": "example-owner/app",
                "verify": {
                    "tier1": [
                        sys.executable,
                        "-c",
                        (
                            "import os, subprocess, tempfile\n"
                            "assert os.environ.get('GIT_CONFIG_GLOBAL') == os.devnull\n"
                            "assert os.environ.get('GIT_CONFIG_KEY_0') == 'user.useConfigOnly'\n"
                            "assert os.environ.get('GIT_CONFIG_VALUE_0') == 'true'\n"
                            "with tempfile.TemporaryDirectory() as d:\n"
                            "    subprocess.run(['git', 'init', '-b', 'main'], cwd=d, check=True, capture_output=True)\n"
                            "    open(d + '/a.txt', 'w').write('x')\n"
                            "    subprocess.run(['git', 'add', 'a.txt'], cwd=d, check=True, capture_output=True)\n"
                            "    subprocess.run(['git', 'commit', '-m', 'fail'], cwd=d, check=True)\n"
                        ),
                    ]
                },
            }
            (wt / ".dev-infra.json").write_text(json.dumps(cfg_obj), encoding="utf-8")
            _git(wt, "add", ".dev-infra.json")
            _git(wt, "commit", "-m", "chore: hermetic verify config")

            pushed: list[list[str]] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "git" and len(cmd_list) > 1 and cmd_list[1] == "push":
                    pushed.append(cmd_list)
                    return subprocess.CompletedProcess(cmd_list, 0, "", "")
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["pr", "list"]:
                        return subprocess.CompletedProcess(cmd_list, 0, "[]", "")
                    if cmd_list[1:3] == ["pr", "create"]:
                        return subprocess.CompletedProcess(cmd_list, 0, "https://github.com/example-owner/app/pull/43\n", "")
                    return subprocess.CompletedProcess(cmd_list, 0, "", "")
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True, env=env, timeout=timeout)

            with self.assertRaisesRegex(ValueError, "Verification failed before push"):
                ship_pr(wt, for_review=True, no_fetch=True, gh_bin="gh", runner=fake_runner)
            self.assertEqual(pushed, [])

            # (b) Failing smoke blocks push
            cfg_bad_smoke = {
                "project": "app",
                "repo": "example-owner/app",
                "verify": {
                    "tier1": [sys.executable, "-c", "print('ok')"],
                    "smoke": [sys.executable, "-c", "import sys; sys.stderr.write('boom'); raise SystemExit(2)"],
                },
            }
            (wt / ".dev-infra.json").write_text(json.dumps(cfg_bad_smoke), encoding="utf-8")
            _git(wt, "add", ".dev-infra.json")
            _git(wt, "commit", "-m", "chore: failing smoke config")
            with self.assertRaisesRegex(ValueError, "Smoke verification failed before push"):
                ship_pr(wt, for_review=True, no_fetch=True, gh_bin="gh", runner=fake_runner)
            self.assertEqual(pushed, [])

            # (c) Passing smoke runs before push and populates summary['smoke']
            cfg_good_smoke = {
                "project": "app",
                "repo": "example-owner/app",
                "verify": {
                    "tier1": [sys.executable, "-c", "print('ok')"],
                    "smoke": [sys.executable, "-c", "print('smoke ok')"],
                },
            }
            (wt / ".dev-infra.json").write_text(json.dumps(cfg_good_smoke), encoding="utf-8")
            _git(wt, "add", ".dev-infra.json")
            _git(wt, "commit", "-m", "chore: passing smoke config")
            res = ship_pr(wt, for_review=True, no_fetch=True, gh_bin="gh", runner=fake_runner)
            self.assertEqual(res["smoke"], "smoke passed")
            self.assertEqual(len(pushed), 1)

    def test_land_branch_fast_forward_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._setup_repo(Path(tmp))
            # Must reject while worktree is still attached
            with self.assertRaises(ValueError):
                land_branch(repo, "feat/x", dry_run=True)

            _git(repo, "worktree", "remove", str(wt))
            preview = land_branch(repo, "feat/x", dry_run=True)
            self.assertTrue(preview["dry_run"])

            landed = land_branch(repo, "feat/x", push=False, verify_tier="1")
            self.assertTrue(landed["deleted_branch"])
            self.assertTrue((repo / "hello.txt").is_file())

    def test_reusable_pr_auto_merge_workflow_check_run_script(self) -> None:
        workflow_path = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
        text = workflow_path.read_text(encoding="utf-8")
        self.assertNotIn('| REQUIRED="$REQUIRED_CHECK" python3 - <<', text)
        self.assertIn("CHECKS_JSON", text)

        start_marker = "CHECKS_JSON=\"$checks_json\" REQUIRED=\"$REQUIRED_CHECK\" python3 - <<'PY'\n"
        start = text.index(start_marker) + len(start_marker)
        end = text.index("\n          PY\n", start)
        snippet = textwrap.dedent(text[start:end])

        cases = [
            ([{"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "success"}], "SUCCESS"),
            ([{"id": 2, "name": "tier0-ci / tier0-ci", "status": "completed", "conclusion": "success"}], "SUCCESS"),
            ([{"id": 3, "name": "tier0-ci / tier0-ci", "status": "in_progress", "conclusion": None}], "PENDING"),
            ([{"id": 4, "name": "tier0-ci / tier0-ci", "status": "completed", "conclusion": "failure"}], "FAILURE"),
            ([{"id": 5, "name": "other / job", "status": "completed", "conclusion": "success"}], "PENDING"),
        ]
        for check_runs, expected in cases:
            env = {
                **os.environ,
                "CHECKS_JSON": json.dumps({"check_runs": check_runs}),
                "REQUIRED": "tier0-ci",
            }
            proc = subprocess.run(
                [sys.executable, "-c", snippet],
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.stdout.strip(), expected, msg=str(check_runs))


if __name__ == "__main__":
    unittest.main()
