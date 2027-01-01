"""Unit tests for dev_infra.auto_heal helpers."""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from dev_infra import auto_heal
from dev_infra.config import AutofixConfig, OpsConfig, ProjectConfig, ProjectPaths, default_config_for_repo


def _make_cfg(
    root: Path,
    *,
    project: str = "demo",
    allowed_authors: tuple[str, ...] = ("owner-bot",),
    high_risk_paths: tuple[str, ...] = ("AGENTS.md", ".dev-infra.json", "configs/"),
    autofix: AutofixConfig | None = None,
    ops: OpsConfig | None = None,
    paths: ProjectPaths | None = None,
) -> ProjectConfig:
    base = default_config_for_repo(root)
    return replace(
        base,
        project=project,
        repo="example-org/demo",
        allowed_authors=allowed_authors,
        high_risk_paths=high_risk_paths,
        autofix=autofix if autofix is not None else base.autofix,
        ops=ops if ops is not None else base.ops,
        paths=paths if paths is not None else base.paths,
    )


def _proc(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


class AutoHealTest(unittest.TestCase):
    def test_hermetic_ci_env(self) -> None:
        base = {"PATH": "/usr/bin", "PYTHONPATH": "/tmp/dirty", "TZ": "America/Los_Angeles", "CUSTOM": "1"}
        env = auto_heal.hermetic_ci_env(base)
        self.assertEqual(env["GIT_CONFIG_GLOBAL"], os.devnull)
        self.assertEqual(env["GIT_CONFIG_NOSYSTEM"], "1")
        self.assertEqual(env["GIT_CONFIG_COUNT"], "1")
        self.assertEqual(env["GIT_CONFIG_KEY_0"], "user.useConfigOnly")
        self.assertEqual(env["GIT_CONFIG_VALUE_0"], "true")
        self.assertEqual(env["TZ"], "UTC")
        self.assertNotIn("PYTHONPATH", env)
        self.assertEqual(env["CUSTOM"], "1")
        # Original mapping is not mutated.
        self.assertEqual(base["PYTHONPATH"], "/tmp/dirty")
        self.assertEqual(base["TZ"], "America/Los_Angeles")

    def test_extract_run_id_from_url(self) -> None:
        self.assertEqual(
            auto_heal.extract_run_id_from_url(
                "https://github.com/org/repo/actions/runs/123456789/job/999"
            ),
            "123456789",
        )
        self.assertEqual(
            auto_heal.extract_run_id_from_url(
                "https://github.com/org/repo/actions/runs/42?check_suite_focus=true"
            ),
            "42",
        )
        self.assertEqual(
            auto_heal.extract_run_id_from_url("https://github.com/org/repo/actions/runs/777"),
            "777",
        )
        self.assertIsNone(auto_heal.extract_run_id_from_url("https://github.com/org/repo/checks/123"))
        self.assertIsNone(auto_heal.extract_run_id_from_url(""))
        self.assertIsNone(auto_heal.extract_run_id_from_url("https://example.invalid/myactions/runs/12"))
        self.assertIsNone(auto_heal.extract_run_id_from_url("https://github.com/org/repo/actions/runs/12abc"))

    def test_extract_failure_excerpt_context_and_bound(self) -> None:
        raw = "\n".join(
            [f"noise {i}" for i in range(20)]
            + [
                "step header",
                "FAIL: test_alpha (tests.test_x.DemoTest)",
                "Traceback (most recent call last):",
                "  File 'a.py', line 10, in test_alpha",
                "AssertionError: 1 != 2",
                "tail line 1",
                "tail line 2",
            ]
            + [f"after {i}" for i in range(20)]
            + ["##[error]Process completed with exit code 1."]
        )
        excerpt = auto_heal.extract_failure_excerpt(raw, max_chars=3500)
        self.assertIn("FAIL: test_alpha", excerpt)
        self.assertIn("AssertionError: 1 != 2", excerpt)
        self.assertIn("##[error]Process completed with exit code 1.", excerpt)
        self.assertNotIn("noise 0", excerpt)

        huge = "\n".join(f"ERROR line {i}: " + ("x" * 60) for i in range(200))
        bounded = auto_heal.extract_failure_excerpt(huge, max_chars=400)
        self.assertLessEqual(len(bounded), 400)
        self.assertIn("ERROR line 0", bounded)
        self.assertIn("ERROR line 199", bounded)

        self.assertEqual(auto_heal.extract_failure_excerpt("", max_chars=200), "")
        self.assertEqual(auto_heal.extract_failure_excerpt("clean line\nno markers"), "clean line\nno markers")

    def test_fetch_failed_ci_log_url_fallback_and_secret_scrubbing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = _make_cfg(root)
            calls: list[list[str]] = []

            # URL resolves directly; clean output passes through.
            def runner_ok(cmd, cwd=None, check=False, capture_output=False, text=False):
                calls.append(list(cmd))
                if cmd[:3] == ["gh", "run", "view"]:
                    return _proc(stdout="ok line\nFAIL: test_boom\nAssertionError: bad\n")
                return _proc(returncode=1)

            out = auto_heal.fetch_failed_ci_log(
                "gh",
                "example-org/demo",
                details_url="https://github.com/example-org/demo/actions/runs/555/job/11",
                head_sha="abc1234",
                cwd=root,
                cfg=cfg,
                runner=runner_ok,
            )
            self.assertIn("FAIL: test_boom", out)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][:4], ["gh", "run", "view", "555"])

            # Fallback to gh run list by head_sha.
            calls.clear()

            def runner_fallback(cmd, cwd=None, check=False, capture_output=False, text=False):
                calls.append(list(cmd))
                if cmd[:3] == ["gh", "run", "list"]:
                    return _proc(stdout=json.dumps([{"databaseId": 888}]))
                if cmd[:3] == ["gh", "run", "view"]:
                    return _proc(stdout="##[error]boom\n")
                return _proc(returncode=1)

            out_fb = auto_heal.fetch_failed_ci_log(
                "gh",
                "example-org/demo",
                details_url="",
                head_sha="deadbeef",
                cwd=root,
                cfg=cfg,
                runner=runner_fallback,
            )
            self.assertIn("##[error]boom", out_fb)
            self.assertEqual(calls[0][:3], ["gh", "run", "list"])
            self.assertEqual(calls[1][:4], ["gh", "run", "view", "888"])

            # Fail-closed secret scrubbing (constructed dynamically so source stays clean).
            fake_tok = "ghp" + "_" + ("A" * 24)

            def runner_secret(cmd, cwd=None, check=False, capture_output=False, text=False):
                return _proc(stdout=f"FAIL: leak\ntoken={fake_tok}\n")

            scrubbed = auto_heal.fetch_failed_ci_log(
                "gh",
                "example-org/demo",
                details_url="https://github.com/example-org/demo/actions/runs/999",
                cwd=root,
                cfg=cfg,
                runner=runner_secret,
            )
            self.assertNotIn(fake_tok, scrubbed)
            self.assertIn("omitted", scrubbed)

            # Synthetic email is allowed; non-synthetic email triggers scrubbing.
            self.assertIn(
                "dev@example.invalid",
                auto_heal.fetch_failed_ci_log(
                    "gh",
                    "example-org/demo",
                    details_url="https://github.com/example-org/demo/actions/runs/1000",
                    cwd=root,
                    cfg=cfg,
                    runner=lambda *a, **kw: _proc(stdout="FAIL: user dev@example.invalid\n"),
                ),
            )

    def test_inspect_all_pr_checks_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = _make_cfg(root)

            # 1) Required check failed with missing output.summary -> enriches via gh run view.
            def runner_missing_summary(cmd, cwd=None, check=False, capture_output=False, text=False):
                if cmd[:2] == ["gh", "api"]:
                    return _proc(
                        stdout=json.dumps(
                            {
                                "check_runs": [
                                    {
                                        "id": 10,
                                        "name": "tier0-ci",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "details_url": "https://github.com/example-org/demo/actions/runs/321/job/1",
                                        "output": {"title": "", "summary": None},
                                    }
                                ]
                            }
                        )
                    )
                if cmd[:3] == ["gh", "run", "view"]:
                    return _proc(stdout="FAIL: test_missing_summary\nAssertionError: nope\n")
                return _proc(returncode=1)

            state, detail = auto_heal.inspect_all_pr_checks(
                "gh", "example-org/demo", "abc1234", "tier0-ci", root, cfg, runner=runner_missing_summary
            )
            self.assertEqual(state, "FAILURE")
            self.assertIn("test_missing_summary", detail)

            # 2) Non-required sibling check failed even though required check succeeded.
            def runner_sibling_fail(cmd, cwd=None, check=False, capture_output=False, text=False):
                if cmd[:2] == ["gh", "api"]:
                    return _proc(
                        stdout=json.dumps(
                            {
                                "check_runs": [
                                    {"id": 10, "name": "ci / tier0-ci", "status": "completed", "conclusion": "success"},
                                    {
                                        "id": 11,
                                        "name": "lint",
                                        "status": "completed",
                                        "conclusion": "failure",
                                        "output": {"title": "lint", "summary": "flake8 reported E501 on src/app.py line 10"},
                                    },
                                ]
                            }
                        )
                    )
                return _proc(returncode=1)

            state, detail = auto_heal.inspect_all_pr_checks(
                "gh", "example-org/demo", "abc1234", "tier0-ci", root, cfg, runner=runner_sibling_fail
            )
            self.assertEqual(state, "FAILURE")
            self.assertIn("flake8 reported E501", detail)

            # 3) Superseded failure followed by rerun success -> SUCCESS.
            def runner_rerun_ok(cmd, cwd=None, check=False, capture_output=False, text=False):
                return _proc(
                    stdout=json.dumps(
                        {
                            "check_runs": [
                                {"id": 10, "name": "tier0-ci", "status": "completed", "conclusion": "failure"},
                                {"id": 20, "name": "tier0-ci", "status": "completed", "conclusion": "success"},
                                {"id": 21, "name": "optional-job", "status": "completed", "conclusion": "skipped"},
                            ]
                        }
                    )
                )

            state, detail = auto_heal.inspect_all_pr_checks(
                "gh", "example-org/demo", "abc1234", "tier0-ci", root, cfg, runner=runner_rerun_ok
            )
            self.assertEqual(state, "SUCCESS")
            self.assertEqual(detail, "tier0-ci")

            # 4) Missing or pending required check -> PENDING.
            state, _ = auto_heal.inspect_all_pr_checks(
                "gh",
                "example-org/demo",
                "abc1234",
                "tier0-ci",
                root,
                cfg,
                runner=lambda *a, **kw: _proc(stdout=json.dumps({"check_runs": []})),
            )
            self.assertEqual(state, "PENDING")

            state, _ = auto_heal.inspect_all_pr_checks(
                "gh",
                "example-org/demo",
                "abc1234",
                "tier0-ci",
                root,
                cfg,
                runner=lambda *a, **kw: _proc(
                    stdout=json.dumps(
                        {"check_runs": [{"id": 1, "name": "tier0-ci", "status": "in_progress"}]}
                    )
                ),
            )
            self.assertEqual(state, "PENDING")

    def test_find_conflict_markers_and_prepare_conflict_merge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            wt = Path(tmp)
            (wt / "a.py").write_text("x = 1\n<<<<<<< HEAD\ny = 2\n=======\ny = 3\n>>>>>>> main\n", encoding="utf-8")
            (wt / "b.md").write_text("Title\n========\nClean text\n", encoding="utf-8")
            (wt / "c.py").write_text("ok = True\n", encoding="utf-8")
            (wt / "d.py").write_text("=======\n", encoding="utf-8")
            self.assertEqual(
                auto_heal.find_conflict_markers(wt, ["d.py", "c.py", "b.md", "a.py", "missing.py", "../escape.py"]),
                ["a.py", "d.py"],
            )

            seen: list[list[str]] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=False, text=False):
                seen.append(list(cmd))
                if cmd[:2] == ["git", "merge"]:
                    return _proc(returncode=1, stdout="CONFLICT")
                if cmd[:2] == ["git", "diff"]:
                    return _proc(stdout="src/z.py\nsrc/a.py\nsrc/z.py\n")
                return _proc(returncode=1)

            conflicts = auto_heal.prepare_conflict_merge(wt, "origin/main", runner=fake_runner)
            self.assertEqual(conflicts, ["src/a.py", "src/z.py"])
            self.assertEqual(seen[0], ["git", "merge", "--no-commit", "--no-ff", "origin/main"])
            self.assertEqual(seen[1], ["git", "diff", "--name-only", "--diff-filter=U"])

            with self.assertRaises(ValueError):
                auto_heal.prepare_conflict_merge(wt, "--abort", runner=fake_runner)

    def test_should_reship_after_heal_allow_and_block_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = _make_cfg(root)
            approved = [{"author": {"login": "owner-bot"}, "body": "/ship"}]
            approved_alt = [{"author": {"login": "owner-bot"}, "body": "Looks great\n/approve\n"}]

            # Allow clean rebase with prior /ship or /approve.
            ok, reason = auto_heal.should_reship_after_heal(
                approved, set(), cfg, mode="rebase", delta_files=[], clean_rebase=True
            )
            self.assertTrue(ok, reason)
            ok, reason = auto_heal.should_reship_after_heal(
                approved_alt, set(), cfg, mode="rebase", delta_files=[], clean_rebase=True
            )
            self.assertTrue(ok, reason)

            # Block dirty rebase.
            ok, _ = auto_heal.should_reship_after_heal(
                approved, set(), cfg, mode="rebase", delta_files=[], clean_rebase=False
            )
            self.assertFalse(ok)

            # Allow test-only and markdown ci_fix delta.
            ok, reason = auto_heal.should_reship_after_heal(
                approved,
                set(),
                cfg,
                mode="ci_fix",
                delta_files=["tests/test_auto_heal.py", "docs/notes.md"],
                clean_rebase=False,
                never_auto_ship_paths=[".github/"],
                is_sensitive_fn=lambda p: p.startswith("secret/"),
            )
            self.assertTrue(ok, reason)

            # Block auto_reship_safe_heals=False.
            class _NoReship:
                test_path_prefixes = ("tests/",)
                auto_reship_safe_heals = False

            cfg_disabled = replace(cfg, autofix=_NoReship())  # type: ignore[arg-type]
            self.assertFalse(
                auto_heal.should_reship_after_heal(
                    approved, set(), cfg_disabled, mode="rebase", delta_files=[], clean_rebase=True
                )[0]
            )

            # Block forbidden labels.
            for lbl in ("auto:needs-human", "review:changes-requested"):
                self.assertFalse(
                    auto_heal.should_reship_after_heal(
                        approved, {lbl}, cfg, mode="rebase", delta_files=[], clean_rebase=True
                    )[0]
                )

            # Block unauthorized author, prose mention, and /approve-design.
            for bad_comments in (
                [{"author": {"login": "stranger"}, "body": "/ship"}],
                [{"author": {"login": "owner-bot"}, "body": "do not /ship yet"}],
                [{"author": {"login": "owner-bot"}, "body": "/approve-design"}],
                [],
            ):
                self.assertFalse(
                    auto_heal.should_reship_after_heal(
                        bad_comments, set(), cfg, mode="rebase", delta_files=[], clean_rebase=True
                    )[0]
                )

            # Block empty allowed_authors (fail-closed).
            cfg_no_authors = replace(cfg, allowed_authors=())
            self.assertFalse(
                auto_heal.should_reship_after_heal(
                    approved, set(), cfg_no_authors, mode="rebase", delta_files=[], clean_rebase=True
                )[0]
            )

            # Block ci_fix touching non-test code, empty delta, high-risk, never_auto_ship_paths, or sensitive path.
            for delta, never_paths, sens_fn in (
                ([], (), None),
                (["src/dev_infra/app.py"], (), None),
                (["AGENTS.md"], (), None),
                ([".github/workflows/ci.yml"], (".github/",), None),
                (["docs/policy.md"], ("docs/policy.md",), None),
                (["docs/private.md"], (), lambda p: p == "docs/private.md"),
                ([".env.md"], (), lambda p: p.startswith(".env")),
                (["tests/../src/app.py"], (), None),
            ):
                ok, _ = auto_heal.should_reship_after_heal(
                    approved,
                    set(),
                    cfg,
                    mode="ci_fix",
                    delta_files=delta,
                    clean_rebase=False,
                    never_auto_ship_paths=never_paths,
                    is_sensitive_fn=sens_fn,
                )
                self.assertFalse(ok, f"expected block for {delta}")

    def test_inspect_default_branch_ci_detection_and_dedupe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = _make_cfg(root)
            sha_tip = "abcdef1234567890"
            sha_old = "1111111234567890"

            runs = [
                {
                    "databaseId": 200,
                    "workflowName": "CI",
                    "event": "push",
                    "headSha": sha_tip,
                    "status": "completed",
                    "conclusion": "failure",
                    "url": "https://github.com/example-org/demo/actions/runs/200",
                },
                {
                    "databaseId": 190,
                    "workflowName": "CI",
                    "event": "push",
                    "headSha": sha_old,
                    "status": "completed",
                    "conclusion": "failure",
                    "url": "https://github.com/example-org/demo/actions/runs/190",
                },
            ]

            def runner(cmd, cwd=None, check=False, capture_output=False, text=False):
                if cmd[:3] == ["gh", "run", "list"]:
                    return _proc(stdout=json.dumps(runs))
                if cmd[:2] == ["git", "rev-parse"]:
                    return _proc(stdout=sha_tip + "\n")
                if cmd[:3] == ["gh", "run", "view"]:
                    return _proc(stdout="FAIL: test_main_red\nAssertionError: boom\n")
                return _proc(returncode=1)

            found = auto_heal.inspect_default_branch_ci(
                "gh", "example-org/demo", "main", root, cfg, open_prs=[], runner=runner
            )
            assert found is not None
            self.assertEqual(found["run_id"], "200")
            self.assertEqual(found["workflow_name"], "CI")
            self.assertEqual(found["head_sha"], sha_tip)
            self.assertIn("test_main_red", found["failure_summary"])

            # Dedupe when fix/ci-main-<sha7> PR is already open.
            self.assertIsNone(
                auto_heal.inspect_default_branch_ci(
                    "gh",
                    "example-org/demo",
                    "main",
                    root,
                    cfg,
                    open_prs=[{"headRefName": f"fix/ci-main-{sha_tip[:7]}"}],
                    runner=runner,
                )
            )

            # Fallback to newest run SHA when origin/main ref is unavailable.
            def runner_no_ref(cmd, cwd=None, check=False, capture_output=False, text=False):
                if cmd[:3] == ["gh", "run", "list"]:
                    return _proc(stdout=json.dumps(runs))
                if cmd[:2] == ["git", "rev-parse"]:
                    return _proc(returncode=1)
                if cmd[:3] == ["gh", "run", "view"]:
                    return _proc(stdout="ERROR: broken\n")
                return _proc(returncode=1)

            found_no_ref = auto_heal.inspect_default_branch_ci(
                "gh", "example-org/demo", "main", root, cfg, runner=runner_no_ref
            )
            assert found_no_ref is not None
            self.assertEqual(found_no_ref["head_sha"], sha_tip)

            # Newer passing rerun on same workflow clears the failure.
            runs_recovered = [
                {
                    "databaseId": 205,
                    "workflowName": "CI",
                    "event": "workflow_dispatch",
                    "headSha": sha_tip,
                    "status": "completed",
                    "conclusion": "success",
                    "url": "https://github.com/example-org/demo/actions/runs/205",
                },
                *runs,
            ]
            self.assertIsNone(
                auto_heal.inspect_default_branch_ci(
                    "gh",
                    "example-org/demo",
                    "main",
                    root,
                    cfg,
                    runner=lambda cmd, **kw: _proc(stdout=json.dumps(runs_recovered))
                    if cmd[:3] == ["gh", "run", "list"]
                    else _proc(stdout=sha_tip),
                )
            )

            # Superseded failure on sha_old does not trigger when origin/main is newer.
            newer_sha = "ffffffff12345678"
            self.assertIsNone(
                auto_heal.inspect_default_branch_ci(
                    "gh",
                    "example-org/demo",
                    "main",
                    root,
                    cfg,
                    runner=lambda cmd, **kw: _proc(stdout=json.dumps([runs[1]]))
                    if cmd[:3] == ["gh", "run", "list"]
                    else _proc(stdout=newer_sha),
                )
            )

            # In-progress retry on tip_sha suppresses firing on an older failure.
            runs_retrying = [
                {
                    "databaseId": 210,
                    "workflowName": "CI",
                    "event": "workflow_dispatch",
                    "headSha": sha_tip,
                    "status": "in_progress",
                    "conclusion": "",
                    "url": "https://github.com/example-org/demo/actions/runs/210",
                },
                *runs,
            ]
            self.assertIsNone(
                auto_heal.inspect_default_branch_ci(
                    "gh",
                    "example-org/demo",
                    "main",
                    root,
                    cfg,
                    runner=lambda cmd, **kw: _proc(stdout=json.dumps(runs_retrying))
                    if cmd[:3] == ["gh", "run", "list"]
                    else _proc(stdout=sha_tip),
                )
            )

    def test_should_autopilot_manage_ops_and_evermind_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            agents = root / "LaunchAgents"
            agents.mkdir()
            live = root / "evermind-live"
            (live / ".git").mkdir(parents=True)

            # External evermind LaunchAgent plists isolate autopilot from deploy and watchdog.
            (agents / "org.evermind.deploy.plist").write_text("plist", encoding="utf-8")
            (agents / "org.evermind.watchdog.plist").write_text("plist", encoding="utf-8")

            evermind_cfg = _make_cfg(
                root,
                project="evermind",
                paths=ProjectPaths(
                    worktree_root=root / "evermind-work",
                    worker_checkout=None,
                    live_checkout=live,
                    data_root=root / "evermind-data",
                ),
                ops=OpsConfig(launchd_prefix="org.evermind", health_url="http://127.0.0.1:8080/health"),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(evermind_cfg, kind="deploy", agents_dir=agents),
                (False, "external_launch_agent"),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(evermind_cfg, kind="watchdog", agents_dir=agents),
                (False, "external_launch_agent"),
            )

            # Explicit bool override takes precedence over plist existence.
            exp_cfg = replace(
                evermind_cfg,
                ops=OpsConfig(
                    launchd_prefix="org.evermind",
                    health_url="http://127.0.0.1:8080/health",
                    autopilot_manage_deploy=True,
                    autopilot_manage_watchdog=False,
                ),
            )
            self.assertTrue(
                auto_heal.should_autopilot_manage_ops(exp_cfg, kind="deploy", agents_dir=agents)[0]
            )
            self.assertFalse(
                auto_heal.should_autopilot_manage_ops(exp_cfg, kind="watchdog", agents_dir=agents)[0]
            )

            # No live service / no health URL returns clear skip reasons.
            empty_cfg = _make_cfg(root, project="libonly", ops=OpsConfig(launchd_prefix="org.libonly"))
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(empty_cfg, kind="deploy", agents_dir=agents),
                (False, "no_live_service"),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(empty_cfg, kind="watchdog", agents_dir=agents),
                (False, "no_health_url"),
            )

            # Managed when no external plist and live checkout / start_command / health_url exist.
            managed_cfg = _make_cfg(
                root,
                project="svc",
                paths=ProjectPaths(
                    worktree_root=root / "svc-work",
                    worker_checkout=None,
                    live_checkout=live,
                    data_root=root / "svc-data",
                ),
                ops=OpsConfig(launchd_prefix="org.svc", health_url="http://127.0.0.1:9000/health"),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(managed_cfg, kind="deploy", agents_dir=agents),
                (True, "managed"),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(managed_cfg, kind="watchdog", agents_dir=agents),
                (True, "managed"),
            )

            start_cmd_cfg = _make_cfg(
                root,
                project="cmdsvc",
                ops=OpsConfig(launchd_prefix="org.cmdsvc", start_command=("python3", "-m", "svc")),
            )
            self.assertEqual(
                auto_heal.should_autopilot_manage_ops(start_cmd_cfg, kind="deploy", agents_dir=agents),
                (True, "managed"),
            )

            with self.assertRaises(ValueError):
                auto_heal.should_autopilot_manage_ops(managed_cfg, kind="backup", agents_dir=agents)

    def test_quota_helpers_and_staleness_safe_escalation_markers(self) -> None:
        self.assertTrue(auto_heal.is_quota_error(RuntimeError("RESOURCE_EXHAUSTED: code 429")))
        self.assertTrue(auto_heal.is_quota_error("Quota reached for model"))
        self.assertFalse(auto_heal.is_quota_error("SyntaxError: invalid syntax"))
        self.assertEqual(auto_heal.parse_quota_cooldown_seconds("Resets in 1h 2m 3s"), 3723)
        self.assertEqual(auto_heal.parse_quota_cooldown_seconds("Resets in 10s"), 300)
        self.assertEqual(auto_heal.parse_quota_cooldown_seconds("Resets in 5h"), 3900)
        self.assertEqual(auto_heal.parse_quota_cooldown_seconds("no hint", default=900), 900)

        sha1 = "a" * 40
        sha2 = "b" * 40
        marker = auto_heal.render_escalation_marker(
            "stale_ci", base_sha=sha1, sha=sha2, restore_label="review:needed"
        )
        parsed = auto_heal.parse_latest_escalation_marker(
            [{"author": {"login": "owner1"}, "body": f"Escalated\n{marker}"}],
            allowed_authors=("owner1",),
            head_sha=sha2,
        )
        self.assertEqual(
            parsed,
            {"kind": "stale_ci", "base_sha": sha1, "sha": sha2, "restore_label": "review:needed"},
        )
        # head_sha mismatch returns None
        self.assertIsNone(
            auto_heal.parse_latest_escalation_marker(
                [{"author": {"login": "owner1"}, "body": marker}],
                allowed_authors=("owner1",),
                head_sha="c" * 40,
            )
        )
        # Newer unmarked auto:needs-human / needs human / disputed comment blocks stale marker
        for phrase in ("Re-adding auto:needs-human manually", "Still needs human review", "Review disputed"):
            self.assertIsNone(
                auto_heal.parse_latest_escalation_marker(
                    [
                        {"author": {"login": "owner1"}, "body": marker},
                        {"author": {"login": "owner1"}, "body": phrase},
                    ],
                    allowed_authors=("owner1",),
                    head_sha=sha2,
                )
            )
        # Unauthorized author comment does not override or provide marker
        self.assertEqual(
            auto_heal.parse_latest_escalation_marker(
                [
                    {"author": {"login": "owner1"}, "body": marker},
                    {"author": {"login": "stranger"}, "body": "auto:needs-human"},
                ],
                allowed_authors=("owner1",),
                head_sha=sha2,
            ),
            parsed,
        )
        # Missing, empty, or null author fails closed when allowed_authors is non-empty (F1)
        for bad_comment in (
            {"author": None, "body": marker},
            {"author": {}, "body": marker},
            {"author": {"login": ""}, "body": marker},
            {"body": marker},
        ):
            self.assertIsNone(
                auto_heal.parse_latest_escalation_marker(
                    [bad_comment],
                    allowed_authors=("owner1",),
                    head_sha=sha2,
                )
            )
            # Also does not override a legitimate earlier allowed-author marker
            self.assertEqual(
                auto_heal.parse_latest_escalation_marker(
                    [
                        {"author": {"login": "owner1"}, "body": marker},
                        {**bad_comment, "body": "auto:needs-human"},
                    ],
                    allowed_authors=("owner1",),
                    head_sha=sha2,
                ),
                parsed,
            )
        # Recovery marker is terminal and supersedes an older infra marker on same head_sha (F2)
        infra_marker = auto_heal.render_escalation_marker(
            "infra", dev_infra_sha=sha1, sha=sha2, restore_label="review:needed"
        )
        rec_marker = auto_heal.render_escalation_marker(
            "recovered", dev_infra_sha="d" * 40, sha=sha2
        )
        self.assertIsNone(
            auto_heal.parse_latest_escalation_marker(
                [
                    {"author": {"login": "owner1"}, "body": infra_marker},
                    {"author": {"login": "owner1"}, "body": f"Auto-retrying\n{rec_marker}"},
                    {"author": {"login": "owner1"}, "body": "Review loop halted: arbiter owner_question"},
                ],
                allowed_authors=("owner1",),
                head_sha=sha2,
            )
        )


if __name__ == "__main__":
    unittest.main()
