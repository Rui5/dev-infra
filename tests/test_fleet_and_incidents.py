"""Tests for fleet registry/dashboard and deduplicated auto-incident issue filing."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import deploy_watcher, fleet, incidents, land_branch, ports, watchdog
from dev_infra.config import load_project_config


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class FleetAndIncidentsTests(unittest.TestCase):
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

    def test_fleet_register_status_table_and_unregister(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            reg = root / "cfg/projects.json"
            ports_reg = root / "cfg/ports.json"
            repo = root / "svc"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "repo": "example-owner/svc",
                        "paths": {"data_root": str(root / "svc-data")},
                    }
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")
            ports.allocate_port("svc", registry_path=ports_reg, start_port=8123, end_port=8125)

            fleet.register_project(repo, registry_path=reg)
            rows = fleet.collect_fleet_status(registry_path=reg, ports_path=ports_reg, offline=True)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["project"], "svc")
            self.assertEqual(rows[0]["port"], 8123)
            self.assertFalse(rows[0]["dirty"])

            table = fleet.format_fleet_table(rows)
            self.assertIn("svc", table)
            self.assertIn("8123", table)

            self.assertTrue(fleet.unregister_project("svc", registry_path=reg))
            self.assertEqual(fleet.collect_fleet_status(registry_path=reg, ports_path=ports_reg, offline=True), [])

    def test_incident_issue_creates_deduplicates_and_scrubs_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "svc", "repo": "example-owner/svc", "paths": {"data_root": str(root / "svc-data")}}),
                encoding="utf-8",
            )
            cfg = load_project_config(repo)
            secret = "gh" + "p_" + "D" * 24

            calls: list[list[str]] = []
            open_issues: list[dict] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok(json.dumps(open_issues), cmd_list)
                if cmd_list[1:3] == ["issue", "create"]:
                    body_idx = cmd_list.index("--body") + 1
                    body = cmd_list[body_idx]
                    self.assertNotIn(secret, body)
                    open_issues.append({"number": 44, "body": body, "url": "https://github.com/example-owner/svc/issues/44", "labels": []})
                    return _ok("https://github.com/example-owner/svc/issues/44\n", cmd_list)
                if cmd_list[1:3] == ["issue", "comment"]:
                    return _ok("", cmd_list)
                return _ok("", cmd_list)

            r1 = incidents.file_incident_issue(
                cfg,
                source="deploy",
                fingerprint="deploy:rollback:deadbeef",
                title="Deploy rollback deadbeef",
                detail=f"boom token={secret}",
                failing_sha="deadbeef1234",
                gh_bin="gh",
                runner=fake_runner,
            )
            self.assertEqual(r1["action"], "created")
            self.assertEqual(r1["issue_number"], 44)
            create_cmd = [c for c in calls if c[1:3] == ["issue", "create"]][0]
            self.assertIn("auto:design", create_cmd)

            # Second call with same fingerprint comments instead of creating a duplicate
            r2 = incidents.file_incident_issue(
                cfg,
                source="deploy",
                fingerprint="deploy:rollback:deadbeef",
                title="Deploy rollback deadbeef",
                detail="still failing",
                failing_sha="deadbeef1234",
                gh_bin="gh",
                runner=fake_runner,
            )
            self.assertEqual(r2["action"], "commented")
            self.assertEqual(r2["issue_number"], 44)
            self.assertEqual(len([c for c in calls if c[1:3] == ["issue", "create"]]), 1)

    def test_watchdog_triggers_incident_hook_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "repo": "example-owner/svc",
                        "paths": {"data_root": str(root / "svc-data")},
                        "ops": {
                            "health_url": "http://127.0.0.1:9999/health",
                            "max_restarts_per_window": 1,
                            "start_command": ["python3", "-c", "print('started')"],
                            "auto_file_incidents": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            filed: list[dict] = []

            def hook(cfg, **kw):
                filed.append(kw)
                return {"action": "created", "issue_number": 99}

            calls = iter([(False, "down"), (True, "HTTP 200")])
            watchdog.run_check(repo, now_ts=10000.0, prober=lambda u, t: next(calls), incident_hook=hook)
            self.assertEqual(filed, [])
            r2 = watchdog.run_check(repo, now_ts=10050.0, prober=lambda u, t: (False, "down"), incident_hook=hook)
            self.assertEqual(r2["reason"], "restart_budget_exhausted")
            self.assertEqual(len(filed), 1)
            self.assertEqual(filed[0]["source"], "watchdog")
            self.assertIs(filed[0]["notify"], False)

    def test_file_incident_issue_notify_false_suppresses_duplicate_alert(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "repo": "example-owner/svc",
                        "paths": {"data_root": str(root / "svc-data")},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_project_config(repo)
            notifs: list[dict] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["issue", "create"]:
                    return _ok("https://github.com/example-owner/svc/issues/88\n", cmd_list)
                return _ok("", cmd_list)

            with patch("dev_infra.incidents.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})):
                r1 = incidents.file_incident_issue(
                    cfg,
                    source="watchdog",
                    fingerprint="watchdog:svc:dedupe-1",
                    title="Watchdog alert",
                    detail="already notified",
                    gh_bin="gh",
                    notify=False,
                    runner=fake_runner,
                )
                self.assertEqual(r1["action"], "created")
                self.assertEqual(notifs, [])

                r2 = incidents.file_incident_issue(
                    cfg,
                    source="ci_heal",
                    fingerprint="ci-main:CI:abc1234",
                    title="CI alert",
                    detail="standalone incident",
                    gh_bin="gh",
                    runner=fake_runner,
                )
                self.assertEqual(r2["action"], "created")
                self.assertEqual(len(notifs), 1)
                self.assertEqual(notifs[0]["severity"], "urgent")

    def test_watchdog_incident_labels_auto_design_and_run_verify_sets_pythonpath(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "src-app"
            (repo / "src/pkg").mkdir(parents=True)
            (repo / "src/pkg/__init__.py").write_text("VAL = 7\n", encoding="utf-8")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "src-app",
                        "repo": "example-owner/src-app",
                        "paths": {"data_root": str(root / "src-app-data")},
                        "verify": {"tier1": ["python3", "-c", "import pkg; assert pkg.VAL == 7"]},
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_project_config(repo)
            ok, msg = land_branch.run_verify(repo, cfg, tier="1")
            self.assertTrue(ok, msg=msg)

            created_cmds: list[list[str]] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if cmd_list[1:3] == ["issue", "list"]:
                    return _ok("[]", cmd_list)
                if cmd_list[1:3] == ["issue", "create"]:
                    created_cmds.append(cmd_list)
                    return _ok("https://github.com/example-owner/src-app/issues/12\n", cmd_list)
                return _ok("", cmd_list)

            res = incidents.file_incident_issue(
                cfg,
                source="watchdog",
                fingerprint="watchdog:src-app:restart_budget_exhausted",
                title="Watchdog restart_budget_exhausted",
                detail="health probe failed",
                gh_bin="gh",
                runner=fake_runner,
            )
            self.assertEqual(res["label"], "auto:design")
            self.assertIn("auto:design", created_cmds[0])


if __name__ == "__main__":
    unittest.main()
