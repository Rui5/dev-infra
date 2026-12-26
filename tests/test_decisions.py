"""Hermetic unit tests for Gemini Decisions API (gemini-decision-2) integration."""

from __future__ import annotations

from collections import namedtuple
from datetime import datetime, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import autofix_worker, decisions, design_reviewer, reviewer_worker, scout
from dev_infra.config import ConfigError, load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class DecisionsIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "DEV_INFRA_DISABLE_EXTERNAL_NOTIFY",
                "DEV_INFRA_DISABLE_DESKTOP_NOTIFY",
                "DEV_INFRA_DISABLE_DECISIONS_API",
                "GEMINI_API_KEY",
                "DEV_INFRA_DECISIONS_CONFIG",
            )
        }
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"
        os.environ.pop("DEV_INFRA_DISABLE_DECISIONS_API", None)
        os.environ.pop("GEMINI_API_KEY", None)
        os.environ.pop("DEV_INFRA_DECISIONS_CONFIG", None)
        usage = namedtuple("usage", ["total", "used", "free"])(100 * 1024**3, 10 * 1024**3, 90 * 1024**3)
        for target, kwargs in (
            ("dev_infra.reviewer_worker._in_quiet_window", {"return_value": False}),
            ("dev_infra.scout.shutil.disk_usage", {"return_value": usage}),
            ("dev_infra.scout._in_quiet_window", {"return_value": False}),
        ):
            p = patch(target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self) -> None:
        for key, old in self._saved_env.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def _setup_repo(self, base: Path, *, dec_extra: dict | None = None) -> Path:
        repo = base / "app"
        origin = base / "origin.git"
        _git(base, "init", "-b", "main", "--bare", str(origin))
        _git(base, "clone", str(origin), str(repo))
        _git(repo, "checkout", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        dec_cfg = {"enabled": True, "model": "gemini-decision-2", "min_confidence": 0.8, "risk_threshold": 0.7}
        if dec_extra:
            dec_cfg.update(dec_extra)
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
                    "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                    "autofix": {
                        "tier2_auto_ship": True,
                        "tier3_auto_ship": True,
                        "auto_triage_issues": True,
                        "scout_enabled": True,
                        "scout_interval_hours": 1,
                        "scout_max_issues_per_day": 2,
                        "scout_max_open_issues": 3,
                    },
                    "decisions": dec_cfg,
                }
            ),
            encoding="utf-8",
        )
        (repo / "docs").mkdir()
        (repo / "docs/PRD.md").write_text("# PRD\nKeep CLI safe and zero-dep.\n", encoding="utf-8")
        (repo / "docs/ROADMAP.md").write_text("# Roadmap\n", encoding="utf-8")
        (repo / "docs/DECISIONS.md").write_text("# Decisions\nNo plaintext HTTP.\n", encoding="utf-8")
        (repo / "src").mkdir()
        (repo / "src/app.py").write_text("VALUE = 1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        _git(repo, "push", "-u", "origin", "main")
        return repo.resolve()

    def test_config_validation_and_defaults(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "plain"
            repo.mkdir()
            default_cfg = load_project_config(repo)
            self.assertFalse(default_cfg.decisions.enabled)
            self.assertEqual(default_cfg.decisions.model, "gemini-decision-2")

            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "plain", "decisions": {"endpoint": "http://insecure.example.invalid/v1"}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_project_config(repo, require_file=True)

            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "plain", "decisions": {"min_confidence": 1.5}}),
                encoding="utf-8",
            )
            with self.assertRaises(ConfigError):
                load_project_config(repo, require_file=True)

    def test_credentials_loading_secret_scrubbing_and_wire_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = self._setup_repo(root)
            cfg = load_project_config(repo)

            # Unconfigured by default
            self.assertEqual(decisions.load_api_key(root / "missing.json"), (None, "unconfigured"))

            # 0600 file loads cleanly
            cfg_file = root / "gemini-decisions.json"
            synthetic_key = "unit-test-placeholder-token"
            cfg_file.write_text(json.dumps({"enabled": True, "api_key": synthetic_key}), encoding="utf-8")
            os.chmod(cfg_file, 0o600)
            self.assertEqual(decisions.load_api_key(cfg_file), (synthetic_key, "config_file"))

            # World-readable 0644 file fails closed
            os.chmod(cfg_file, 0o644)
            self.assertEqual(decisions.load_api_key(cfg_file), (None, "invalid_config"))

            # Env var takes precedence unless disabled
            os.environ["GEMINI_API_KEY"] = synthetic_key
            self.assertEqual(decisions.load_api_key(cfg_file), (synthetic_key, "env"))
            os.environ["DEV_INFRA_DISABLE_DECISIONS_API"] = "1"
            self.assertEqual(decisions.load_api_key(cfg_file), (None, "disabled_by_env"))
            os.environ.pop("DEV_INFRA_DISABLE_DECISIONS_API", None)

            # Secret inside outgoing input is blocked before transport call
            called = False

            def boom_transport(url, headers, payload, timeout):
                nonlocal called
                called = True
                return {"answers": {}}

            secret = "gh" + "p_" + "Q" * 24
            blocked = decisions.create_decisions(
                f"diff leak={secret}",
                {"q": {"type": "noul", "instructions": "safe?"}},
                cfg=cfg,
                transport=boom_transport,
            )
            self.assertFalse(blocked["ok"])
            self.assertEqual(blocked["error"], "outgoing_input_unsafe")
            self.assertFalse(called)

            # Wire payload verification + API key never leaked on error
            captured: dict = {}

            def ok_transport(url, headers, payload, timeout):
                captured["url"] = url
                captured["headers"] = headers
                captured["payload"] = payload
                return {"answers": {"is_ok": {"type": "noul", "noul": 0.9, "confidence": 0.95}}}

            ok_res = decisions.create_decisions(
                "Add CSV export flag",
                {"is_ok": {"type": "noul", "instructions": "Is this safe?"}},
                cfg=cfg,
                transport=ok_transport,
            )
            self.assertTrue(ok_res["ok"])
            self.assertEqual(captured["url"], "https://generativelanguage.googleapis.com/v1beta/decisions")
            self.assertEqual(captured["headers"]["x-goog-api-key"], synthetic_key)
            self.assertEqual(captured["payload"]["model"], "gemini-decision-2")
            self.assertIn("is_ok", captured["payload"]["questions"])

            # Error path does not expose key
            def err_transport(url, headers, payload, timeout):
                raise RuntimeError(f"failed with {synthetic_key}")

            err_res = decisions.create_decisions(
                "benign",
                {"q": {"type": "noul", "instructions": "ok?"}},
                cfg=cfg,
                transport=err_transport,
            )
            self.assertFalse(err_res["ok"])
            self.assertNotIn(synthetic_key, json.dumps(err_res))

            # CLI status never prints the key
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = decisions.main(["status", "--repo", str(repo)])
            self.assertEqual(code, 0)
            self.assertNotIn(synthetic_key, buf.getvalue())
            self.assertTrue(json.loads(buf.getvalue())["key_configured"])

    def test_stage1_semantic_issue_triage_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)
            issues = [
                {"number": 1, "state": "OPEN", "author": {"login": "owner1"}, "title": "Switch auth to JWT", "body": "Replace login check", "labels": []},
                {"number": 2, "state": "OPEN", "author": {"login": "owner1"}, "title": "Fix off-by-one", "body": "Acceptance criteria: returns 2", "labels": []},
                {"number": 3, "state": "OPEN", "author": {"login": "owner1"}, "title": "Ambiguous tweak", "body": "maybe improve it", "labels": []},
            ]

            def fake_transport(url, headers, payload, timeout):
                inp = payload["input"]
                if "Switch auth to JWT" in inp:
                    return {
                        "answers": {
                            "route": {"type": "choice", "choice": "auto_design", "confidence": 0.95},
                            "risk_tier": {"type": "choice", "choice": "high", "probabilities": {"high": 0.92}, "confidence": 0.93},
                            "work_kind": {"type": "choice", "choice": "feature", "confidence": 0.9},
                            "has_verifiable_spec": {"type": "noul", "noul": 0.3, "confidence": 0.85},
                        }
                    }
                if "Fix off-by-one" in inp:
                    return {
                        "answers": {
                            "route": {"type": "choice", "choice": "auto_ready", "confidence": 0.94},
                            "risk_tier": {"type": "choice", "choice": "low", "probabilities": {"high": 0.02}, "confidence": 0.95},
                            "work_kind": {"type": "choice", "choice": "bug", "confidence": 0.96},
                            "has_verifiable_spec": {"type": "noul", "noul": 0.91, "confidence": 0.9},
                        }
                    }
                # Low confidence -> conservatively routes to auto:design
                return {
                    "answers": {
                        "route": {"type": "choice", "choice": "auto_ready", "confidence": 0.5},
                        "risk_tier": {"type": "choice", "choice": "low", "probabilities": {"high": 0.1}, "confidence": 0.5},
                        "work_kind": {"type": "choice", "choice": "chore", "confidence": 0.5},
                        "has_verifiable_spec": {"type": "noul", "noul": 0.6, "confidence": 0.4},
                    }
                }

            edits: list[list[str]] = []

            def fake_gh(cmd, cwd=None, check=False, capture_output=True, text=True):
                edits.append([str(c) for c in cmd])
                return _ok("", cmd)

            def dec_fn(c, issue, prd_text=""):
                return decisions.evaluate_issue_triage(c, issue, prd_text=prd_text, api_key="k", transport=fake_transport)

            triaged = autofix_worker.triage_untriaged_issues(repo, issues, cfg, gh_bin="gh", decisions_fn=dec_fn, runner=fake_gh)
            by_num = {t["issue"]: t for t in triaged}
            self.assertEqual(by_num[1]["label"], "auto:design")
            self.assertIn("risk:high", by_num[1]["extra_labels"])
            self.assertIn("type:feature", by_num[1]["extra_labels"])
            self.assertEqual(by_num[2]["label"], "auto:ready")
            self.assertIn("risk:low", by_num[2]["extra_labels"])
            self.assertEqual(by_num[3]["label"], "auto:design")

            # Transport failure falls back cleanly to deterministic triage
            def failing_transport(url, headers, payload, timeout):
                raise ConnectionError("offline")

            fb_issues = [{"number": 4, "state": "OPEN", "author": {"login": "owner1"}, "title": "Bug", "body": "fix", "labels": []}]
            fb_triaged = autofix_worker.triage_untriaged_issues(
                repo,
                fb_issues,
                cfg,
                gh_bin="gh",
                decisions_fn=lambda c, i, prd_text="": decisions.evaluate_issue_triage(
                    c, i, prd_text=prd_text, api_key="k", transport=failing_transport
                ),
                runner=fake_gh,
            )
            self.assertEqual(fb_triaged[0]["label"], "auto:ready")

    def test_stage2_pr_safety_gate_monotonically_upgrades_tier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            _git(repo, "checkout", "-b", "autofix/issue-4")
            (repo / "src/app.py").write_text("VALUE = 4  # auth bypass\n", encoding="utf-8")
            _git(repo, "add", "src/app.py")
            _git(repo, "commit", "-m", "fix(#4): tweak auth")
            sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            _git(repo, "push", "-u", "origin", "autofix/issue-4")
            _git(repo, "checkout", "main")

            real_run = subprocess.run

            def run_case(risk_prob: float) -> tuple[dict, list[list[str]], list[str]]:
                pr_edits: list[list[str]] = []
                comments: list[str] = []

                def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                    cmd_list = [str(c) for c in cmd]
                    head = Path(cmd_list[0]).name
                    if head == "gh":
                        if cmd_list[1:3] == ["pr", "list"]:
                            return _ok(
                                json.dumps(
                                    [
                                        {
                                            "number": 4,
                                            "title": "fix(#4): tweak",
                                            "headRefName": "autofix/issue-4",
                                            "headRefOid": sha,
                                            "labels": [{"name": "review:needed"}],
                                            "author": {"login": "owner1"},
                                            "isDraft": True,
                                            "url": "https://github.com/example-owner/app/pull/4",
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(json.dumps({"comments": [], "files": [{"path": "src/app.py", "additions": 1, "deletions": 1}]}), cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            pr_edits.append(cmd_list)
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["pr", "comment"]:
                            comments.append(" ".join(cmd_list))
                            return _ok("", cmd_list)
                    if head == "agy":
                        return _ok(json.dumps({"findings": [], "summary": "ok"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

                def fake_transport(url, headers, payload, timeout):
                    return {
                        "answers": {
                            "touches_auth_or_secrets": {"type": "noul", "noul": risk_prob, "confidence": 0.95},
                            "destructive_migration_or_data_loss": {"type": "noul", "noul": 0.01, "confidence": 0.95},
                            "weakens_or_bypasses_tests": {"type": "noul", "noul": 0.01, "confidence": 0.95},
                            "introduces_paid_external_api": {"type": "noul", "noul": 0.01, "confidence": 0.95},
                            "matches_issue_scope": {"type": "noul", "noul": 0.95, "confidence": 0.95},
                            "semantic_risk_tier": {"type": "choice", "choice": "tier_1" if risk_prob > 0.7 else "tier_3", "confidence": 0.92},
                        }
                    }

                with patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"):
                    res = reviewer_worker.run_once(
                        repo,
                        decisions_fn=lambda c, **kw: decisions.evaluate_pr_safety_gate(c, api_key="k", transport=fake_transport, **kw),
                        runner=fake_runner,
                    )
                return res, pr_edits, comments

            # High semantic risk upgrades small src/ PR from Tier 3 -> Tier 1
            res_hi, edits_hi, comments_hi = run_case(0.92)
            self.assertEqual(res_hi["tier"], 1)
            self.assertFalse(any("--add-label" in c and "tier:3" in c for c in edits_hi))
            self.assertTrue(any("--remove-label" in c and "tier:3" in c for c in edits_hi))
            self.assertTrue(any("Tier 1" in c and "Owner /ship required" in c for c in comments_hi))

            # Reset reviewer state & confirm clean safety gate keeps Tier 3
            _, st_path, _, _ = reviewer_worker.state_paths(load_project_config(repo))
            if st_path.exists():
                st_path.unlink()
            res_ok, edits_ok, _ = run_case(0.05)
            self.assertEqual(res_ok["tier"], 3)
            self.assertTrue(any("--add-label" in c and "tier:3" in c for c in edits_ok))

    def test_stage3_design_fast_path_and_slicing_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            agy_called = 0
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                nonlocal agy_called
                if Path(cmd[0]).name == "agy":
                    agy_called += 1
                    return _ok(json.dumps({"verdict": "promote", "summary": "sliced", "child_slices": [{"title": "S1", "body": "b"}]}), cmd)
                return real_run(cmd, cwd=cwd, check=check, capture_output=True, text=True)

            # Fast-path promote skips agy
            def promote_transport(url, headers, payload, timeout):
                return {
                    "answers": {
                        "aligned_with_prd": {"type": "noul", "noul": 0.94, "confidence": 0.95},
                        "conflicts_with_decisions": {"type": "noul", "noul": 0.05, "confidence": 0.95},
                        "touches_tier1_risk": {"type": "noul", "noul": 0.05, "confidence": 0.95},
                        "needs_slicing": {"type": "noul", "noul": 0.1, "confidence": 0.92},
                        "verdict": {"type": "choice", "choice": "promote", "confidence": 0.93},
                    }
                }

            res_p = design_reviewer.review_design(
                repo,
                {"number": 1, "title": "Small tweak", "labels": []},
                "tiny plan",
                decisions_fn=lambda c, **kw: decisions.evaluate_design_fast_path(c, api_key="k", transport=promote_transport, **kw),
                runner=fake_runner,
            )
            self.assertEqual(res_p["verdict"], "promote")
            self.assertTrue(res_p.get("fast_path"))
            self.assertEqual(agy_called, 0)

            # Tier 1 risk escalates without agy
            def t1_transport(url, headers, payload, timeout):
                return {
                    "answers": {
                        "aligned_with_prd": {"type": "noul", "noul": 0.8, "confidence": 0.9},
                        "conflicts_with_decisions": {"type": "noul", "noul": 0.05, "confidence": 0.9},
                        "touches_tier1_risk": {"type": "noul", "noul": 0.91, "confidence": 0.93},
                        "needs_slicing": {"type": "noul", "noul": 0.1, "confidence": 0.9},
                        "verdict": {"type": "choice", "choice": "promote", "confidence": 0.7},
                    }
                }

            res_t1 = design_reviewer.review_design(
                repo,
                {"number": 2, "title": "Change token format", "labels": []},
                "auth token plan",
                decisions_fn=lambda c, **kw: decisions.evaluate_design_fast_path(c, api_key="k", transport=t1_transport, **kw),
                runner=fake_runner,
            )
            self.assertEqual(res_t1["verdict"], "needs_human")
            self.assertEqual(agy_called, 0)

            # needs_slicing=True falls back to generative agy
            def slice_transport(url, headers, payload, timeout):
                return {
                    "answers": {
                        "aligned_with_prd": {"type": "noul", "noul": 0.9, "confidence": 0.9},
                        "conflicts_with_decisions": {"type": "noul", "noul": 0.05, "confidence": 0.9},
                        "touches_tier1_risk": {"type": "noul", "noul": 0.05, "confidence": 0.9},
                        "needs_slicing": {"type": "noul", "noul": 0.85, "confidence": 0.9},
                        "verdict": {"type": "choice", "choice": "promote", "confidence": 0.9},
                    }
                }

            res_s = design_reviewer.review_design(
                repo,
                {"number": 3, "title": "Big feature", "labels": []},
                "multi-slice plan",
                decisions_fn=lambda c, **kw: decisions.evaluate_design_fast_path(c, api_key="k", transport=slice_transport, **kw),
                runner=fake_runner,
            )
            self.assertEqual(agy_called, 1)
            self.assertEqual(len(res_s["child_slices"]), 1)

    def test_stage4_scout_proposal_filter_and_risk_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve(), dec_extra={"scout_min_score": 3.0})
            t0 = datetime(2026, 6, 2, 18, 0, tzinfo=timezone.utc)
            created: list[list[str]] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(json.dumps([{"number": 1, "title": "Add export flag", "state": "CLOSED", "labels": []}]), cmd_list)
                    if cmd_list[1:3] == ["issue", "create"]:
                        created.append(cmd_list)
                        return _ok(f"https://github.com/example-owner/app/issues/{10 + len(created)}\n", cmd_list)
                if head == "agy":
                    return _ok(
                        json.dumps(
                            {
                                "proposals": [
                                    {"title": "Export option CLI", "body": "semantic dup", "kind": "feature", "risk": "low"},
                                    {"title": "Harden secret check", "body": "tighten auth", "kind": "fix", "risk": "low"},
                                ]
                            }
                        ),
                        cmd_list,
                    )
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            def fake_transport(url, headers, payload, timeout):
                if "Export option CLI" in payload["input"]:
                    return {
                        "answers": {
                            "is_duplicate": {"type": "noul", "noul": 0.91, "confidence": 0.95},
                            "is_tier1_risk": {"type": "noul", "noul": 0.05, "confidence": 0.95},
                            "value_score": {"type": "score", "score": 4.0, "confidence": 0.9},
                            "boundedness_score": {"type": "score", "score": 4.0, "confidence": 0.9},
                        }
                    }
                return {
                    "answers": {
                        "is_duplicate": {"type": "noul", "noul": 0.05, "confidence": 0.95},
                        "is_tier1_risk": {"type": "noul", "noul": 0.92, "confidence": 0.94},
                        "value_score": {"type": "score", "score": 4.5, "confidence": 0.9},
                        "boundedness_score": {"type": "score", "score": 4.0, "confidence": 0.9},
                    }
                }

            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                res = scout.run_once(
                    repo,
                    now=t0,
                    decisions_fn=lambda c, **kw: decisions.evaluate_scout_proposal(c, api_key="k", transport=fake_transport, **kw),
                    runner=fake_runner,
                )
            self.assertEqual(res["created_issues"], [11])
            self.assertEqual(len(created), 1)
            self.assertIn("Harden secret check", created[0])
            self.assertIn("risk:high", created[0])
            self.assertIn("auto:design", created[0])


if __name__ == "__main__":
    unittest.main()
