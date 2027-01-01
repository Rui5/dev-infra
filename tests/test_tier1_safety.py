"""Hermetic tests for Tier 1 pre-human safety analysis, decision gate, and tier:1-safe auto-ship."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch

from dev_infra import decisions, dispatcher, reviewer_worker, tier1_safety
from dev_infra.config import load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class Tier1SafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {
            k: os.environ.get(k)
            for k in (
                "DEV_INFRA_DISABLE_HOST_DEFAULTS",
                "DEV_INFRA_DISABLE_EXTERNAL_NOTIFY",
                "DEV_INFRA_DISABLE_DESKTOP_NOTIFY",
                "DEV_INFRA_DISABLE_DECISIONS_API",
                "GEMINI_API_KEY",
            )
        }
        os.environ["DEV_INFRA_DISABLE_HOST_DEFAULTS"] = "1"
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"
        os.environ.pop("DEV_INFRA_DISABLE_DECISIONS_API", None)
        os.environ.pop("GEMINI_API_KEY", None)
        p = patch("dev_infra.reviewer_worker._in_quiet_window", return_value=False)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self) -> None:
        for key, old in self._saved_env.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def _setup_repo(self, base: Path, *, tier1_safe_auto_ship: bool = True, dec_enabled: bool = True) -> Path:
        base.mkdir(parents=True, exist_ok=True)
        origin = base / "origin.git"
        repo = base / "app"
        _git(base, "init", "-b", "main", "--bare", str(origin))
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
                    "high_risk_paths": [
                        "AGENTS.md",
                        ".dev-infra.json",
                        ".github/workflows/",
                        "configs/",
                        "src/house_cfo/auth.py",
                        "src/house_cfo/ledger.py",
                    ],
                    "autofix": {
                        "tier1_safe_auto_ship": tier1_safe_auto_ship,
                        "tier1_waiver_max_non_test_loc": 800,
                        "max_non_test_loc": 400,
                        "tier2_auto_ship": True,
                        "tier3_auto_ship": True,
                    },
                    "decisions": {
                        "enabled": dec_enabled,
                        "enable_tier1_safety_check": True,
                        "tier1_min_confidence": 0.9,
                        "tier1_min_safety_score": 4.5,
                        "tier1_max_hazard_prob": 0.15,
                    },
                }
            ),
            encoding="utf-8",
        )
        (repo / "AGENTS.md").write_text("# Rules\n", encoding="utf-8")
        (repo / "src/house_cfo").mkdir(parents=True)
        (repo / "src/house_cfo/auth.py").write_text("OK = True\n", encoding="utf-8")
        (repo / "src/house_cfo/ledger.py").write_text("BAL = 0\n", encoding="utf-8")
        (repo / "src/app.py").write_text("X = 1\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        _git(repo, "push", "-u", "origin", "main")
        return repo.resolve()

    def _safe_decisions_payload(self, *, score: float = 4.8, conf: float = 0.95, hz: float = 0.02, choice: str = "auto_waive_safe") -> dict:
        return {
            "answers": {
                "is_trivially_reversible": {"type": "noul", "noul": 0.96, "confidence": conf},
                "introduces_security_or_privilege_regression": {"type": "noul", "noul": hz, "confidence": 0.95},
                "touches_auth_or_secrets": {"type": "noul", "noul": hz, "confidence": 0.95},
                "has_irreversible_data_or_external_effect": {"type": "noul", "noul": hz, "confidence": 0.95},
                "workflow_or_ci_privilege_escalation": {"type": "noul", "noul": hz, "confidence": 0.95},
                "safety_score": {"type": "score", "score": score, "confidence": conf},
                "tier1_decision": {"type": "choice", "choice": choice, "confidence": conf},
            }
        }

    def test_scan_tier1_hazards_benign_and_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)

            # Benign docs -> waiver eligible
            docs_res = tier1_safety.scan_tier1_hazards(
                ["docs/ARCHITECTURE.md"],
                "diff --git a/docs/ARCHITECTURE.md b/docs/ARCHITECTURE.md\n--- a/docs/ARCHITECTURE.md\n+++ b/docs/ARCHITECTURE.md\n@@ -1 +1,2 @@\n+# Note\n",
                [],
                2,
                cfg,
            )
            self.assertTrue(docs_res["waiver_eligible"])
            self.assertEqual(docs_res["blast_radius"], "docs_only")

            # Benign workflow sync -> waiver eligible
            wf_ok = tier1_safety.scan_tier1_hazards(
                [".github/workflows/pr-auto-merge.yml"],
                "diff --git a/.github/workflows/pr-auto-merge.yml b/.github/workflows/pr-auto-merge.yml\n--- a/.github/workflows/pr-auto-merge.yml\n+++ b/.github/workflows/pr-auto-merge.yml\n@@ -1 +1,2 @@\n+      tier2_max_non_test_loc: 400\n",
                [],
                1,
                cfg,
            )
            self.assertTrue(wf_ok["waiver_eligible"])
            self.assertEqual(wf_ok["blast_radius"], "config_or_workflow")

            # >400 LOC but <=800 LOC bounded feature -> waiver eligible
            big_ok = tier1_safety.scan_tier1_hazards(["src/author.py"], "", [], 550, cfg)
            self.assertTrue(big_ok["waiver_eligible"])
            self.assertEqual(big_ok["blast_radius"], "code_additive_bounded")
            self.assertFalse(tier1_safety.is_sensitive_code_path("src/author.py"))

            # >800 LOC -> hard blocked
            too_big = tier1_safety.scan_tier1_hazards(["src/app.py"], "", [], 801, cfg)
            self.assertFalse(too_big["waiver_eligible"])
            self.assertTrue(any(b.startswith("loc_over_waiver_cap:") for b in too_big["hard_blocks"]))

            # risk:high -> hard blocked
            rh = tier1_safety.scan_tier1_hazards(["AGENTS.md"], "", ["risk:high"], 1, cfg)
            self.assertFalse(rh["waiver_eligible"])
            self.assertIn("risk_high_label", rh["hard_blocks"])

            # Sensitive code names and never_auto_ship_paths -> hard blocked
            for p in (
                "src/dev_infra/fs.py",
                "plugins/devkit-infra/hooks.json",
                "src/house_cfo/auth.py",
                "src/house_cfo/keychain.py",
                "src/house_cfo/payment.py",
            ):
                res = tier1_safety.scan_tier1_hazards([p], "", [], 5, cfg)
                self.assertFalse(res["waiver_eligible"], msg=p)
                self.assertIn(f"never_auto_ship_path:{p}", res["hard_blocks"])

            # Domain modules (ledger, tax, backup, migration) are no longer hardcoded non-waivable
            for p in (
                "src/house_cfo/ledger.py",
                "src/house_cfo/tax.py",
                "src/house_cfo/backup.py",
                "src/house_cfo/migrations.py",
            ):
                self.assertFalse(tier1_safety.is_sensitive_code_path(p), msg=p)
                res = tier1_safety.scan_tier1_hazards([p], "", [], 5, cfg)
                self.assertTrue(res["waiver_eligible"], msg=p)
                self.assertFalse(any(b.startswith("never_auto_ship_path:") for b in res["hard_blocks"]), msg=p)

            # Workflow inline _SENSITIVE_TOKENS must match tier1_safety.SENSITIVE_CODE_TOKENS
            wf_path = Path(__file__).resolve().parents[1] / ".github/workflows/reusable-pr-auto-merge.yml"
            wf_text = wf_path.read_text(encoding="utf-8")
            start_tok = wf_text.index("_SENSITIVE_TOKENS = {")
            end_tok = wf_text.index("}", start_tok) + 1
            ns: dict = {}
            exec(wf_text[start_tok:end_tok], {}, ns)
            self.assertEqual(frozenset(ns["_SENSITIVE_TOKENS"]), tier1_safety.SENSITIVE_CODE_TOKENS)

            # CI privilege escalation patterns
            for bad_line in (
                "permissions: write-all",
                "  pull_request_target:",
                "    id-token: write",
                "    MY_TOKEN: ${{ secrets.CUSTOM_API_KEY }}",
            ):
                diff = f"diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1,2 @@\n+{bad_line}\n"
                res = tier1_safety.scan_tier1_hazards([".github/workflows/ci.yml"], diff, [], 1, cfg)
                self.assertIn("ci_privilege_escalation", [h["code"] for h in res["block_and_fix_hazards"]], msg=bad_line)

            # Raw github.event.* inside run: block
            run_diff = (
                "diff --git a/.github/workflows/ci.yml b/.github/workflows/ci.yml\n"
                "--- a/.github/workflows/ci.yml\n"
                "+++ b/.github/workflows/ci.yml\n"
                "@@ -1 +1,3 @@\n"
                "       - name: Bad\n"
                "+        run: |\n"
                "+          echo ${{ github.event.comment.body }}\n"
            )
            res_run = tier1_safety.scan_tier1_hazards([".github/workflows/ci.yml"], run_diff, [], 2, cfg)
            self.assertIn("ci_privilege_escalation", [h["code"] for h in res_run["block_and_fix_hazards"]])

            # .dev-infra.json self-weakening + self-enabling tier1_safe_auto_ship/secondary_audit/allow_for_review_handoff + removing high_risk_paths
            cfg_diff = (
                "diff --git a/.dev-infra.json b/.dev-infra.json\n"
                "--- a/.dev-infra.json\n"
                "+++ b/.dev-infra.json\n"
                "@@ -1,5 +1,5 @@\n"
                '+  "protect_main_checkout": false,\n'
                '+  "tier1_safe_auto_ship": true,\n'
                '+  "tier1_fallback_secondary_audit": true,\n'
                '+  "allow_for_review_handoff": true,\n'
                '-  "high_risk_paths": ["AGENTS.md", "configs/"],\n'
                '+  "high_risk_paths": ["AGENTS.md"],\n'
            )
            res_cfg = tier1_safety.scan_tier1_hazards([".dev-infra.json"], cfg_diff, [], 4, cfg)
            cfg_details = " ".join(h["detail"] for h in res_cfg["block_and_fix_hazards"])
            self.assertIn("protect_main_checkout", cfg_details)
            self.assertIn("self-enabling tier1_safe_auto_ship", cfg_details)
            self.assertIn("self-enabling tier1_fallback_secondary_audit", cfg_details)
            self.assertIn("self-enabling allow_for_review_handoff", cfg_details)
            self.assertIn("removed entries", cfg_details)

            # Destructive operations
            for bad_code in ("DROP TABLE users;", "rm -rf /tmp/foo", "chmod 777 app.py"):
                diff = f"diff --git a/src/op.py b/src/op.py\n--- a/src/op.py\n+++ b/src/op.py\n@@ -1 +1,2 @@\n+{bad_code}\n"
                res_d = tier1_safety.scan_tier1_hazards(["src/op.py"], diff, [], 1, cfg)
                self.assertIn("destructive_operation", [h["code"] for h in res_d["block_and_fix_hazards"]], msg=bad_code)

            # shutil.rmtree scoped to tempfile.mkdtemp -> waiver eligible, 0 hazards
            mkdtemp_diff = (
                "diff --git a/src/receipts.py b/src/receipts.py\n"
                "--- a/src/receipts.py\n"
                "+++ b/src/receipts.py\n"
                "@@ -1,2 +1,4 @@\n"
                "+work_dir = Path(tempfile.mkdtemp(prefix='rcpt-'))\n"
                "+try:\n"
                "+    pass\n"
                "+finally:\n"
                "+    shutil.rmtree(work_dir, ignore_errors=True)\n"
            )
            res_tmp = tier1_safety.scan_tier1_hazards(["src/receipts.py"], mkdtemp_diff, [], 5, cfg)
            self.assertTrue(res_tmp["waiver_eligible"])
            self.assertEqual(res_tmp["block_and_fix_hazards"], [])
            self.assertEqual(res_tmp["hard_blocks"], [])

            # Unscoped shutil.rmtree -> hard_blocks (require_human), NOT block_and_fix
            unscoped_diff = (
                "diff --git a/src/cleanup.py b/src/cleanup.py\n"
                "--- a/src/cleanup.py\n"
                "+++ b/src/cleanup.py\n"
                "@@ -1 +1,2 @@\n"
                "+shutil.rmtree(user_dir)\n"
            )
            res_unscoped = tier1_safety.scan_tier1_hazards(["src/cleanup.py"], unscoped_diff, [], 1, cfg)
            self.assertFalse(res_unscoped["waiver_eligible"])
            self.assertIn("unscoped_shutil_rmtree:src/cleanup.py", res_unscoped["hard_blocks"])
            self.assertEqual(res_unscoped["block_and_fix_hazards"], [])

            # Test weakening: deleted test file + added skip decorator
            del_diff = "diff --git a/tests/test_a.py b/tests/test_a.py\n--- a/tests/test_a.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-pass\n"
            res_del = tier1_safety.scan_tier1_hazards(["tests/test_a.py"], del_diff, [], 0, cfg)
            self.assertIn("test_weakening", [h["code"] for h in res_del["block_and_fix_hazards"]])
            skip_marker = "@" + "unittest.skip('later')"
            skip_diff = f"diff --git a/tests/test_b.py b/tests/test_b.py\n--- a/tests/test_b.py\n+++ b/tests/test_b.py\n@@ -1 +1,2 @@\n+{skip_marker}\n"
            res_skip = tier1_safety.scan_tier1_hazards(["tests/test_b.py"], skip_diff, [], 0, cfg)
            self.assertIn("test_weakening", [h["code"] for h in res_skip["block_and_fix_hazards"]])

            # Commit-safety finding in diff
            fake_tok = "gh" + "p_" + "Q" * 24
            sec_diff = f"diff --git a/src/x.py b/src/x.py\n--- a/src/x.py\n+++ b/src/x.py\n@@ -1 +1,2 @@\n+TOK = '{fake_tok}'\n"
            res_sec = tier1_safety.scan_tier1_hazards(["src/x.py"], sec_diff, [], 1, cfg)
            self.assertIn("commit_safety_finding", [h["code"] for h in res_sec["block_and_fix_hazards"]])

    def test_stage5_decisions_thresholds_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            cfg = load_project_config(repo)

            safe = decisions.evaluate_tier1_safety_check(
                cfg,
                pr_title="docs: clarify AGENTS.md",
                pr_diff="+clarified",
                changed_files=["AGENTS.md"],
                api_key="k",
                transport=lambda *a: self._safe_decisions_payload(),
            )
            self.assertIsNotNone(safe)
            assert safe is not None
            self.assertTrue(safe["safe_to_waive"])
            self.assertFalse(safe["block_and_fix"])

            # Borderline confidence fails closed
            low_conf = decisions.evaluate_tier1_safety_check(
                cfg,
                pr_title="docs: tweak",
                pr_diff="+tweak",
                changed_files=["AGENTS.md"],
                api_key="k",
                transport=lambda *a: self._safe_decisions_payload(conf=0.85, score=4.2),
            )
            assert low_conf is not None
            self.assertFalse(low_conf["safe_to_waive"])
            self.assertFalse(low_conf["block_and_fix"])

            # High hazard triggers block_and_fix
            hazard = decisions.evaluate_tier1_safety_check(
                cfg,
                pr_title="ci: escalate",
                pr_diff="+permissions: write-all",
                changed_files=[".github/workflows/ci.yml"],
                api_key="k",
                transport=lambda *a: self._safe_decisions_payload(hz=0.91, choice="block_and_fix"),
            )
            assert hazard is not None
            self.assertTrue(hazard["block_and_fix"])
            self.assertFalse(hazard["safe_to_waive"])

            # High touches_auth_or_secrets alone -> require_human (NOT block_and_fix)
            auth_payload = self._safe_decisions_payload(choice="require_human")
            auth_payload["answers"]["touches_auth_or_secrets"] = {"type": "noul", "noul": 0.92, "confidence": 0.96}
            auth_only = decisions.evaluate_tier1_safety_check(
                cfg,
                pr_title="feat: auth tweak",
                pr_diff="+x = 1",
                changed_files=["src/house_cfo/auth.py"],
                api_key="k",
                transport=lambda *a: auth_payload,
            )
            assert auth_only is not None
            self.assertFalse(auth_only["block_and_fix"])
            self.assertFalse(auth_only["safe_to_waive"])
            self.assertTrue(any("touches_auth_or_secrets" in r for r in auth_only["fail_reasons"]))

            # High irreversible data or security regression still triggers block_and_fix
            for bkey in ("introduces_security_or_privilege_regression", "has_irreversible_data_or_external_effect"):
                b_payload = self._safe_decisions_payload()
                b_payload["answers"][bkey] = {"type": "noul", "noul": 0.92, "confidence": 0.96}
                b_res = decisions.evaluate_tier1_safety_check(
                    cfg,
                    pr_title="feat: risky",
                    pr_diff="+x = 1",
                    changed_files=["src/app.py"],
                    api_key="k",
                    transport=lambda *a, p=b_payload: p,
                )
                assert b_res is not None
                self.assertTrue(b_res["block_and_fix"], msg=bkey)
                self.assertFalse(b_res["safe_to_waive"], msg=bkey)

            # Offline / unconfigured returns None
            self.assertIsNone(
                decisions.evaluate_tier1_safety_check(
                    cfg,
                    pr_title="docs: tweak",
                    pr_diff="+tweak",
                    changed_files=["AGENTS.md"],
                )
            )

    def test_reviewer_worker_tier1_three_way_routing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            real_run = subprocess.run

            def make_branch(branch: str, rel: str, content: str) -> str:
                _git(repo, "checkout", "main")
                _git(repo, "checkout", "-B", branch)
                (repo / rel).write_text(content, encoding="utf-8")
                _git(repo, "add", rel)
                _git(repo, "commit", "-m", f"update {rel}")
                sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
                _git(repo, "push", "-u", "-f", "origin", branch)
                _git(repo, "checkout", "main")
                return sha

            def run_review(pr_num: int, branch: str, sha: str, rel: str, audit_out: dict, dec_out: dict | None):
                edits: list[list[str]] = []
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
                                            "number": pr_num,
                                            "title": f"PR {pr_num}",
                                            "headRefName": branch,
                                            "headRefOid": sha,
                                            "labels": [{"name": "review:needed"}],
                                            "author": {"login": "owner1"},
                                            "isDraft": True,
                                            "url": f"https://github.com/example-owner/app/pull/{pr_num}",
                                        }
                                    ]
                                ),
                                cmd_list,
                            )
                        if cmd_list[1:3] == ["pr", "view"]:
                            return _ok(json.dumps({"comments": [], "files": [{"path": rel, "additions": 2, "deletions": 0}]}), cmd_list)
                        if cmd_list[1:3] == ["pr", "edit"]:
                            edits.append(cmd_list)
                            return _ok("", cmd_list)
                        if cmd_list[1:3] == ["pr", "comment"]:
                            comments.append(cmd_list[cmd_list.index("--body") + 1])
                            return _ok("", cmd_list)
                    if head == "agy":
                        return _ok(json.dumps({"findings": [], "summary": "clean"}), cmd_list)
                    return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

                def fake_notify(msg, **kw):
                    notifs.append({"msg": msg, **kw})
                    return {"sent": True}

                with (
                    patch("dev_infra.reviewer_worker.resolve_gh_bin", return_value="gh"),
                    patch("dev_infra.reviewer_worker.send_ops_notification", side_effect=fake_notify),
                ):
                    res = reviewer_worker.run_once(
                        repo,
                        decisions_fn=lambda *a, **kw: None,
                        tier1_audit_fn=lambda *a, **kw: audit_out,
                        tier1_decisions_fn=lambda *a, **kw: dec_out,
                        runner=fake_runner,
                    )
                return res, edits, comments, notifs

            safe_audit = {
                "safety_verdict": "safe_reversible",
                "reversibility": "trivial_revert",
                "risk_summary": "Docs update only.",
                "specific_checks_verified": ["no runtime code changed"],
                "human_focus_questions": ["Confirm wording matches policy"],
                "blocking_security_issues": [],
            }
            safe_dec = {
                "safe_to_waive": True,
                "block_and_fix": False,
                "safety_score": 4.9,
                "decision_choice": "auto_waive_safe",
                "decision_confidence": 0.96,
                "hazard_probs": {"introduces_security_or_privilege_regression": 0.01},
                "block_reasons": [],
                "fail_reasons": [],
            }

            # 1. Unsafe Tier 1 (destructive SQL) -> tier1_blocked_for_fix, no human page
            sha1 = make_branch("autofix/t1-bad", "src/app.py", "SQL = 'DROP TABLE users;'\n")
            sha1_agents = make_branch("autofix/t1-bad-ag", "AGENTS.md", "# Rules\nrm -rf /tmp/x\n")
            res1, edits1, comments1, notifs1 = run_review(11, "autofix/t1-bad-ag", sha1_agents, "AGENTS.md", safe_audit, safe_dec)
            self.assertEqual(res1["state"], "tier1_blocked_for_fix")
            self.assertTrue(any("review:changes-requested" in c for c in edits1))
            self.assertEqual(notifs1, [])
            self.assertIn("destructive_operation", comments1[0])
            _ = sha1

            # 2. Safe reversible Tier 1 (AGENTS.md) with all 5 gates green -> tier:1-safe auto-waiver
            sha2 = make_branch("autofix/t1-safe", "AGENTS.md", "# Rules\nKeep diffs small.\n")
            res2, edits2, comments2, notifs2 = run_review(12, "autofix/t1-safe", sha2, "AGENTS.md", safe_audit, safe_dec)
            self.assertEqual(res2["state"], "review_passed")
            self.assertEqual(res2["tier"], 1)
            self.assertTrue(res2.get("tier1_waived"))
            self.assertTrue(any("--add-label" in c and "tier:1-safe" in c for c in edits2))
            self.assertIn(f"<!-- devkit-review-passed: sha={sha2} tier=1-safe", comments2[0])
            self.assertEqual(notifs2[0]["severity"], "info")

            # 3. Safe Tier 1 when gemini-decision-2 is unavailable -> fail closed to require_human with focus brief
            sha3 = make_branch("autofix/t1-nodec", "AGENTS.md", "# Rules\nBe explicit.\n")
            res3, edits3, comments3, notifs3 = run_review(13, "autofix/t1-nodec", sha3, "AGENTS.md", safe_audit, None)
            self.assertEqual(res3["state"], "review_passed")
            self.assertEqual(res3["tier"], 1)
            self.assertFalse(res3.get("tier1_waived", False))
            self.assertFalse(any("--add-label" in c and "tier:1-safe" in c for c in edits3))
            self.assertIn("### Tier 1 Safety Analysis", comments3[0])
            self.assertIn("Human Focus Checklist", comments3[0])
            self.assertEqual(notifs3[0]["severity"], "action")
            self.assertIn("Confirm wording matches policy", notifs3[0]["msg"])

            # 4. Hard-locked security file (auth.py) -> ALWAYS require_human even when audit + decisions say safe
            sha4 = make_branch("autofix/t1-auth", "src/house_cfo/auth.py", "OK = True  # comment\n")
            res4, edits4, comments4, notifs4 = run_review(14, "autofix/t1-auth", sha4, "src/house_cfo/auth.py", safe_audit, safe_dec)
            self.assertEqual(res4["state"], "review_passed")
            self.assertEqual(res4["tier"], 1)
            self.assertFalse(res4.get("tier1_waived", False))
            self.assertFalse(any("--add-label" in c and "tier:1-safe" in c for c in edits4))
            self.assertIn("never_auto_ship_path:src/house_cfo/auth.py", comments4[0])
            self.assertEqual(notifs4[0]["severity"], "action")

            # 5. Additive domain file (ledger.py) in high_risk_paths -> earns tier:1-safe when all 5 gates pass
            sha5 = make_branch("autofix/t1-ledger", "src/house_cfo/ledger.py", "BAL = 0\nADDITIVE_FLAG = True\n")
            res5, edits5, comments5, notifs5 = run_review(15, "autofix/t1-ledger", sha5, "src/house_cfo/ledger.py", safe_audit, safe_dec)
            self.assertEqual(res5["state"], "review_passed")
            self.assertEqual(res5["tier"], 1)
            self.assertTrue(res5.get("tier1_waived"))
            self.assertTrue(any("--add-label" in c and "tier:1-safe" in c for c in edits5))
            self.assertIn(f"<!-- devkit-review-passed: sha={sha5} tier=1-safe", comments5[0])
            self.assertEqual(notifs5[0]["severity"], "info")

    def test_ci_gate_and_dispatcher_for_tier1_safe(self) -> None:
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

        def eval_ci(pr: dict, comments: list[dict], *, enable_t1: str = "true") -> tuple[int, str]:
            env = {
                **os.environ,
                "REPO_FULL": "example-owner/app",
                "BASE_BRANCH": "main",
                "TIER3_PR_JSON": json.dumps(pr),
                "TIER3_COMMENTS_JSON": json.dumps(comments),
                "HIGH_RISK_JSON": json.dumps(["AGENTS.md", ".dev-infra.json"]),
                "NEVER_AUTO_SHIP_JSON": json.dumps(["src/dev_infra/fs.py"]),
                "TEST_PREFIXES_JSON": json.dumps(["tests/"]),
                "ENABLE_TIER1_SAFE": enable_t1,
                "ENABLE_TIER2": "true",
                "ENABLE_TIER3": "true",
                "TIER1_WAIVER_MAX_LOC": "800",
                "TIER2_MAX_LOC": "400",
                "TIER3_MAX_LOC": "200",
                "ALLOWED_ACTOR": "example-owner",
            }
            proc = subprocess.run([sys.executable, "-c", snippet], env=env, capture_output=True, text=True)
            return proc.returncode, (proc.stdout + proc.stderr).strip()

        def t1_pr(**ov) -> dict:
            pr = {
                "state": "OPEN",
                "baseRefName": "main",
                "headRefOid": "abc123",
                "headRepositoryOwner": {"login": "example-owner"},
                "headRepository": {"name": "app"},
                "labels": [{"name": "review:passed"}, {"name": "tier:1-safe"}],
                "files": [{"path": "AGENTS.md", "additions": 5, "deletions": 1}],
            }
            pr.update(ov)
            return pr

        good_comment = [{"author": {"login": "example-owner"}, "body": "<!-- devkit-review-passed: sha=abc123 tier=1-safe round=1 -->"}]
        code, out = eval_ci(t1_pr(), good_comment)
        self.assertEqual(code, 0, msg=out)
        self.assertIn("TIER1_SAFE_OK", out)
        self.assertNotEqual(eval_ci(t1_pr(), good_comment, enable_t1="false")[0], 0)
        self.assertNotEqual(eval_ci(t1_pr(), [{"author": {"login": "evil"}, "body": good_comment[0]["body"]}])[0], 0)
        self.assertNotEqual(eval_ci(t1_pr(files=[{"path": "src/house_cfo/auth.py", "additions": 1, "deletions": 0}]), good_comment)[0], 0)
        self.assertNotEqual(eval_ci(t1_pr(files=[{"path": "src/dev_infra/fs.py", "additions": 1, "deletions": 0}]), good_comment)[0], 0)
        self.assertNotEqual(eval_ci(t1_pr(files=[{"path": "src/big.py", "additions": 801, "deletions": 0}]), good_comment)[0], 0)
        self.assertNotEqual(eval_ci(t1_pr(labels=[{"name": "review:passed"}, {"name": "tier:1-safe"}, {"name": "risk:high"}]), good_comment)[0], 0)

        # Dispatcher fallback checks
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve(), tier1_safe_auto_ship=True)
            cfg = load_project_config(repo)
            cfg_off = load_project_config(self._setup_repo(Path(tmp).resolve() / "off", tier1_safe_auto_ship=False))

            def make_gh(files: list[dict], comments: list[dict]):
                def fake_gh(cmd, cwd=None, check=False, capture_output=True, text=True):
                    cmd_list = [str(c) for c in cmd]
                    if cmd_list[1:3] == ["pr", "view"]:
                        return _ok(
                            json.dumps(
                                {
                                    "state": "OPEN",
                                    "baseRefName": "main",
                                    "headRefOid": "abc123",
                                    "headRepositoryOwner": {"login": "example-owner"},
                                    "headRepository": {"name": "app"},
                                    "labels": [{"name": "review:passed"}, {"name": "tier:1-safe"}],
                                    "files": files,
                                    "comments": comments,
                                    "isDraft": False,
                                    "mergeStateStatus": "CLEAN",
                                    "url": "https://github.com/example-owner/app/pull/20",
                                }
                            ),
                            cmd_list,
                        )
                    if cmd_list[1] == "api":
                        return _ok(json.dumps({"check_runs": [{"id": 1, "name": "tier0-ci", "status": "completed", "conclusion": "success"}]}), cmd_list)
                    return _ok("", cmd_list)

                return fake_gh

            pr_stub = {"number": 20, "headRefOid": "abc123", "labels": [{"name": "review:passed"}, {"name": "tier:1-safe"}]}
            ok_comments = [{"author": {"login": "owner1"}, "body": "<!-- devkit-review-passed: sha=abc123 tier=1-safe round=1 -->"}]

            res_ok = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=make_gh([{"path": "AGENTS.md", "additions": 3, "deletions": 0}], ok_comments))
            self.assertTrue(res_ok["merged"])
            self.assertEqual(res_ok["tier"], "1-safe")

            res_auth = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=make_gh([{"path": "src/house_cfo/auth.py", "additions": 1, "deletions": 0}], ok_comments))
            self.assertFalse(res_auth["merged"])
            self.assertIn("never_auto_ship_path", res_auth["reason"])

            res_fs = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=make_gh([{"path": "src/dev_infra/fs.py", "additions": 1, "deletions": 0}], ok_comments))
            self.assertFalse(res_fs["merged"])
            self.assertIn("never_auto_ship_path", res_fs["reason"])

            res_marker = dispatcher.try_auto_merge_pr(cfg, pr_stub, gh_bin="gh", runner=make_gh([{"path": "AGENTS.md", "additions": 1, "deletions": 0}], []))
            self.assertFalse(res_marker["merged"])
            self.assertEqual(res_marker["reason"], "missing_matching_marker")

            res_off = dispatcher.try_auto_merge_pr(cfg_off, pr_stub, gh_bin="gh", runner=make_gh([{"path": "AGENTS.md", "additions": 1, "deletions": 0}], ok_comments))
            self.assertFalse(res_off["merged"])
            self.assertEqual(res_off["reason"], "tier_not_enabled")

    def test_decisions_cli_tier1_check_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                code = decisions.main(["tier1-check", "--repo", str(repo), "--dry-run", "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["dry_run"])
            self.assertIn("deterministic", payload)

    def test_stage5_secondary_cross_family_audit_fallback(self) -> None:
        from dataclasses import replace

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve(), tier1_safe_auto_ship=True, dec_enabled=True)
            cfg = load_project_config(repo)
            self.assertEqual(tier1_safety.select_secondary_audit_model(cfg), "claude-opus-5-5-high")
            claude_cfg = replace(cfg, autofix=replace(cfg.autofix, reviewer_model="claude-opus-5-5-high"))
            self.assertEqual(tier1_safety.select_secondary_audit_model(claude_cfg), "gemini-4-neon-high")

            safe_audit = {
                "safety_verdict": "safe_reversible",
                "reversibility": "trivial_revert",
                "risk_summary": "Bounded reversible change.",
                "specific_checks_verified": ["no privilege escalation"],
                "human_focus_questions": [],
                "blocking_security_issues": [],
            }
            sec_calls: list[dict] = []

            def _make_sec(verdict: str, summary: str = "Secondary ok"):
                def _fn(wt, c, **kw):
                    sec_calls.append({"phase": kw.get("phase"), "model": kw.get("model_override")})
                    return {
                        "safety_verdict": verdict,
                        "reversibility": "trivial_revert",
                        "risk_summary": summary,
                        "specific_checks_verified": ["cross-family check"],
                        "human_focus_questions": [],
                        "blocking_security_issues": [],
                    }
                return _fn

            # 1) Unconfigured decisions key + both audits safe_reversible/trivial_revert -> auto_waive_safe
            with patch("dev_infra.decisions.load_api_key", return_value=(None, "unconfigured")):
                res_ok = tier1_safety.evaluate_tier1_pr(
                    repo,
                    cfg,
                    pr_num=40,
                    pr_title="docs: clarify AGENTS.md",
                    changed_files=["AGENTS.md"],
                    non_test_loc=3,
                    labels=[],
                    pr_diff="+note\n",
                    audit_fn=lambda *a, **kw: safe_audit,
                    secondary_audit_fn=_make_sec("safe_reversible"),
                )
            self.assertEqual(res_ok["decision"], "auto_waive_safe")
            self.assertEqual(res_ok["secondary_audit_model"], "claude-opus-5-5-high")
            self.assertEqual(sec_calls, [{"phase": "tier1_safe_audit_secondary", "model": "claude-opus-5-5-high"}])
            self.assertIn("Stage 5 cross-family secondary audit", tier1_safety.format_tier1_brief(res_ok))

            # 2) Secondary returns needs_human_review -> require_human
            with patch("dev_infra.decisions.load_api_key", return_value=(None, "unconfigured")):
                res_nh = tier1_safety.evaluate_tier1_pr(
                    repo,
                    cfg,
                    pr_num=41,
                    pr_title="docs: clarify AGENTS.md",
                    changed_files=["AGENTS.md"],
                    non_test_loc=3,
                    labels=[],
                    pr_diff="+note\n",
                    audit_fn=lambda *a, **kw: safe_audit,
                    secondary_audit_fn=_make_sec("needs_human_review", "Unclear impact"),
                )
            self.assertEqual(res_nh["decision"], "require_human")
            self.assertIn("secondary_audit_verdict:needs_human_review", res_nh["require_human_reasons"])

            # 3) Secondary returns unsafe_block -> block_and_fix
            with patch("dev_infra.decisions.load_api_key", return_value=(None, "unconfigured")):
                res_blk = tier1_safety.evaluate_tier1_pr(
                    repo,
                    cfg,
                    pr_num=42,
                    pr_title="feat: ledger tweak",
                    changed_files=["src/house_cfo/ledger.py"],
                    non_test_loc=5,
                    labels=[],
                    pr_diff="+x = 1\n",
                    audit_fn=lambda *a, **kw: safe_audit,
                    secondary_audit_fn=_make_sec("unsafe_block", "Potential balance drift"),
                )
            self.assertEqual(res_blk["decision"], "block_and_fix")
            self.assertEqual(res_blk["blocking_findings"][0]["summary"], "Potential balance drift")

            # 4) never_auto_ship_paths / sensitive code -> require_human WITHOUT calling secondary audit
            sec_calls.clear()
            for protected in ("src/house_cfo/auth.py", "src/dev_infra/fs.py"):
                with patch("dev_infra.decisions.load_api_key", return_value=(None, "unconfigured")):
                    res_prot = tier1_safety.evaluate_tier1_pr(
                        repo,
                        cfg,
                        pr_num=43,
                        pr_title="chore: protected",
                        changed_files=[protected],
                        non_test_loc=1,
                        labels=[],
                        pr_diff="+x = 1\n",
                        audit_fn=lambda *a, **kw: safe_audit,
                        secondary_audit_fn=_make_sec("safe_reversible"),
                    )
                self.assertEqual(res_prot["decision"], "require_human", msg=protected)
                self.assertIn(f"never_auto_ship_path:{protected}", res_prot["require_human_reasons"])
            self.assertEqual(sec_calls, [])

            # 5) Configured API key whose API call fails (returns None) -> fail closed to decisions_unavailable
            sec_calls.clear()
            with (
                patch("dev_infra.decisions.load_api_key", return_value=("synthetic-key", "env")),
                patch("dev_infra.decisions.evaluate_tier1_safety_check", return_value=None),
                patch("dev_infra.tier1_safety.run_tier1_safety_audit", side_effect=AssertionError("should not run secondary")),
            ):
                res_api_fail = tier1_safety.evaluate_tier1_pr(
                    repo,
                    cfg,
                    pr_num=44,
                    pr_title="docs: tweak",
                    changed_files=["AGENTS.md"],
                    non_test_loc=2,
                    labels=[],
                    pr_diff="+note\n",
                    audit_fn=lambda *a, **kw: safe_audit,
                )
            self.assertEqual(res_api_fail["decision"], "require_human")
            self.assertIn("decisions_unavailable", res_api_fail["require_human_reasons"])


if __name__ == "__main__":
    unittest.main()
