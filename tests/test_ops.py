"""Tests for ops_notify, watchdog, deploy_watcher, live_checkout, and init_project."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import plistlib
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import config, deploy_watcher, init_project, live_checkout, ops_notify, smoke, watchdog
from dev_infra.fs import StorageError, write_exec_wrapper, write_launch_agent_plist


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class OpsAndInitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_ext = os.environ.get("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY")
        self._old_desk = os.environ.get("DEV_INFRA_DISABLE_DESKTOP_NOTIFY")
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"
        os.environ.pop("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY", None)

    def tearDown(self) -> None:
        for key, old in (
            ("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY", self._old_ext),
            ("DEV_INFRA_DISABLE_DESKTOP_NOTIFY", self._old_desk),
        ):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def test_ops_notify_loads_0600_config_and_invokes_relay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            out_file = root / "relay.out"
            relay = root / "relay.sh"
            relay.write_text(f'#!/bin/sh\nprintf "%s" "$1" > "{out_file}"\n', encoding="utf-8")
            os.chmod(relay, 0o700)

            cfg_file = root / "ops-notify.json"
            cfg_file.write_text(
                json.dumps({"enabled": True, "channel": "synthetic", "command": str(relay)}),
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)

            res = ops_notify.send_ops_notification(
                "line1\nline2",
                project="svc",
                source="watchdog",
                config_path=cfg_file,
                desktop=False,
            )
            self.assertTrue(res["external_sent"])
            self.assertEqual(out_file.read_text(encoding="utf-8"), "[svc:watchdog] line1 line2")

            # World-readable config must fail closed
            os.chmod(cfg_file, 0o644)
            self.assertIsNone(ops_notify.load_ops_notify_config(cfg_file))

    def test_ops_notify_structured_json_severity_quiet_hours_and_scrub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            out_file = root / "relay.json"
            relay = root / "json-relay.py"
            relay.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"open({str(out_file)!r}, 'w', encoding='utf-8').write(sys.stdin.read())\n",
                encoding="utf-8",
            )
            os.chmod(relay, 0o700)

            cfg_file = root / "ops-notify.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "channel": "telegram",
                        "format": "json",
                        "command": str(relay),
                        "quiet_hours_start": "23:00",
                        "quiet_hours_end": "08:00",
                        "timezone": "UTC",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)

            # Action during quiet hours (01:00 UTC) -> silent=True
            night = datetime(2026, 6, 1, 1, 0, tzinfo=timezone.utc)
            res_action = ops_notify.send_ops_notification(
                "PR #7 ready",
                project="svc",
                source="reviewer",
                severity="action",
                url="https://github.com/example-owner/svc/pull/7",
                actions=[{"label": "Ship", "kind": "pr_comment", "body": "/ship"}],
                repo="example-owner/svc",
                target_kind="pr",
                target_number=7,
                config_path=cfg_file,
                desktop=False,
                now=night,
            )
            self.assertTrue(res_action["external_sent"])
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["severity"], "action")
            self.assertTrue(payload["silent"])
            self.assertEqual(payload["actions"][0]["label"], "Ship")

            # Urgent during quiet hours -> NOT silent
            ops_notify.send_ops_notification(
                "Service down",
                project="svc",
                source="watchdog",
                severity="urgent",
                config_path=cfg_file,
                desktop=False,
                now=night,
            )
            p_urgent = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertFalse(p_urgent["silent"])

            # Info during daytime -> always silent
            day = datetime(2026, 6, 1, 14, 0, tzinfo=timezone.utc)
            ops_notify.send_ops_notification(
                "Tier 3 shipped",
                project="svc",
                source="reviewer",
                severity="info",
                config_path=cfg_file,
                desktop=False,
                now=day,
            )
            p_info = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(p_info["silent"])

            # Secret token in message must be scrubbed (never sent raw)
            tok = "gh" + "p_" + "C" * 24
            ops_notify.send_ops_notification(
                f"leak {tok}",
                project="svc",
                source="watchdog",
                severity="urgent",
                config_path=cfg_file,
                desktop=False,
                now=day,
            )
            p_scrub = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertNotIn(tok, p_scrub["message"])

    def test_ops_notify_noise_filters_dedupe_and_preserves_urgent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            sent_log = root / "sent.log"
            relay = root / "relay.py"
            relay.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"with open({str(sent_log)!r}, 'a', encoding='utf-8') as f:\n"
                "    f.write(sys.stdin.read() + '\\n')\n",
                encoding="utf-8",
            )
            os.chmod(relay, 0o700)

            cfg_file = root / "ops-notify.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "channel": "telegram",
                        "format": "json",
                        "command": str(relay),
                        "external_min_severity": "action",
                        "suppress_external_sources": ["proceed", "scout"],
                        "dedupe_window_seconds": 1800,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)
            t0 = datetime(2026, 6, 1, 14, 0, tzinfo=timezone.utc)

            # Info suppressed below min severity
            r_info = ops_notify.send_ops_notification(
                "Auto-merged PR #7 (Tier 2).",
                project="svc",
                source="dispatch",
                severity="info",
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            self.assertFalse(r_info["external_sent"])
            self.assertEqual(r_info["suppressed_reason"], "below_min_severity")

            # Suppressed source blocked for action, always delivered for urgent
            r_proc = ops_notify.send_ops_notification(
                "Waiting on decision",
                project="svc",
                source="proceed",
                severity="action",
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            self.assertFalse(r_proc["external_sent"])
            self.assertEqual(r_proc["suppressed_reason"], "suppressed_source:proceed")

            r_proc_urg = ops_notify.send_ops_notification(
                "Critical failure",
                project="svc",
                source="proceed",
                severity="urgent",
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            self.assertTrue(r_proc_urg["external_sent"])
            self.assertIsNone(r_proc_urg["suppressed_reason"])

            # Dedupe identical action alert within 1800s; allow different PR and after window
            r_rev1 = ops_notify.send_ops_notification(
                "PR #7 needs human",
                project="svc",
                source="reviewer",
                severity="action",
                repo="example-owner/svc",
                target_kind="pr",
                target_number=7,
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            self.assertTrue(r_rev1["external_sent"])
            r_rev2 = ops_notify.send_ops_notification(
                "PR #7 needs human",
                project="svc",
                source="reviewer",
                severity="action",
                repo="example-owner/svc",
                target_kind="pr",
                target_number=7,
                config_path=cfg_file,
                desktop=False,
                now=datetime(2026, 6, 1, 14, 10, tzinfo=timezone.utc),
            )
            self.assertFalse(r_rev2["external_sent"])
            self.assertEqual(r_rev2["suppressed_reason"], "deduped")
            r_rev_other = ops_notify.send_ops_notification(
                "PR #8 needs human",
                project="svc",
                source="reviewer",
                severity="action",
                repo="example-owner/svc",
                target_kind="pr",
                target_number=8,
                config_path=cfg_file,
                desktop=False,
                now=datetime(2026, 6, 1, 14, 10, tzinfo=timezone.utc),
            )
            self.assertTrue(r_rev_other["external_sent"])
            r_rev_after = ops_notify.send_ops_notification(
                "PR #7 needs human",
                project="svc",
                source="reviewer",
                severity="action",
                repo="example-owner/svc",
                target_kind="pr",
                target_number=7,
                config_path=cfg_file,
                desktop=False,
                now=datetime(2026, 6, 1, 14, 30, 1, tzinfo=timezone.utc),
            )
            self.assertTrue(r_rev_after["external_sent"])

            # Urgent is never deduped
            r_u1 = ops_notify.send_ops_notification(
                "Service down",
                project="svc",
                source="watchdog",
                severity="urgent",
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            r_u2 = ops_notify.send_ops_notification(
                "Service down",
                project="svc",
                source="watchdog",
                severity="urgent",
                config_path=cfg_file,
                desktop=False,
                now=t0,
            )
            self.assertTrue(r_u1["external_sent"])
            self.assertTrue(r_u2["external_sent"])

            state_file = root / "ops-notify-state.json"
            self.assertTrue(state_file.is_file())
            self.assertEqual(state_file.stat().st_mode & 0o777, 0o600)

    def test_watchdog_restarts_within_budget_and_alerts_when_exhausted(self) -> None:
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "paths": {"data_root": str(root / "svc-data")},
                        "ops": {
                            "health_url": "http://127.0.0.1:9999/health",
                            "start_command": ["python3", "-c", "print('started')"],
                            "max_restarts_per_window": 1,
                        },
                    }
                ),
                encoding="utf-8",
            )
            # First unhealthy probe -> restarts and becomes healthy
            calls = iter([(False, "down"), (True, "HTTP 200")])
            r1 = watchdog.run_check(repo, now_ts=1000.0, prober=lambda u, t: next(calls))
            self.assertEqual(r1["state"], "restarted_healthy")

            # Second unhealthy probe inside window -> budget exhausted
            r2 = watchdog.run_check(repo, now_ts=1100.0, prober=lambda u, t: (False, "down"))
            self.assertEqual(r2["state"], "attention_required")
            self.assertEqual(r2["reason"], "restart_budget_exhausted")

    def test_deploy_watcher_verifies_and_rolls_back_on_failed_health(self) -> None:
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))

            repo = root / "app"
            _git(root, "clone", str(origin), str(repo))
            _git(repo, "checkout", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "paths": {
                            "worktree_root": str(root / "app-work"),
                            "data_root": str(root / "app-data"),
                        },
                        "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                        "ops": {
                            "health_url": "http://127.0.0.1:9998/health",
                            "start_command": ["python3", "-c", "print('reloaded')"],
                            "app_reload_paths": ["src/"],
                            "manual_reload_paths": ["configs/"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (repo / "src").mkdir()
            (repo / "src/app.py").write_text("v = 1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1")
            _git(repo, "push", "-u", "origin", "main")

            # Push v2 from a second clone
            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "src/app.py").write_text("v = 2\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            # Non-quiet UTC time (18:00 UTC = 10:00 PT)
            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            res = deploy_watcher.run_poll(repo, now=daytime, prober=lambda u, t: (False, "HTTP 503"))
            self.assertEqual(res["state"], "rolled_back")
            self.assertEqual((repo / "src/app.py").read_text(encoding="utf-8"), "v = 1\n")

            # Re-poll same failed SHA -> blocked by circuit breaker
            res2 = deploy_watcher.run_poll(repo, now=daytime, prober=lambda u, t: (True, "HTTP 200"))
            self.assertEqual(res2["state"], "blocked_sha")

    def test_watchdog_retries_before_notifying_until_budget_exhausted(self) -> None:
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
                            "start_command": ["python3", "-c", "print('started')"],
                            "max_restarts_per_window": 3,
                            "auto_file_incidents": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            notifs: list[dict] = []
            incidents_filed: list[dict] = []

            def hook(cfg, **kw):
                incidents_filed.append(kw)
                return {"action": "created", "issue_number": 55}

            with patch("dev_infra.watchdog.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})):
                r1 = watchdog.run_check(repo, now_ts=2000.0, prober=lambda u, t: (False, "down"), incident_hook=hook)
                r2 = watchdog.run_check(repo, now_ts=2060.0, prober=lambda u, t: (False, "down"), incident_hook=hook)
            self.assertEqual(r1["state"], "restart_failed")
            self.assertTrue(r1["retrying"])
            self.assertFalse(r1["notified"])
            self.assertEqual(r2["state"], "restart_failed")
            self.assertTrue(r2["retrying"])
            self.assertFalse(r2["notified"])
            self.assertEqual(notifs, [])
            self.assertEqual(incidents_filed, [])

            with patch("dev_infra.watchdog.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})):
                r3 = watchdog.run_check(repo, now_ts=2120.0, prober=lambda u, t: (False, "down"), incident_hook=hook)
            self.assertEqual(r3["state"], "restart_failed")
            self.assertFalse(r3["retrying"])
            self.assertTrue(r3["notified"])
            self.assertEqual(len(notifs), 1)
            self.assertEqual(notifs[0]["severity"], "urgent")
            self.assertEqual(len(incidents_filed), 1)
            self.assertIs(incidents_filed[0]["notify"], False)

            # Recovery on attempt 2 sends zero notifications total
            repo2 = root / "svc2"
            repo2.mkdir()
            (repo2 / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc2",
                        "paths": {"data_root": str(root / "svc2-data")},
                        "ops": {
                            "health_url": "http://127.0.0.1:9999/health",
                            "start_command": ["python3", "-c", "print('started')"],
                            "max_restarts_per_window": 3,
                        },
                    }
                ),
                encoding="utf-8",
            )
            notifs2: list[dict] = []
            probes = iter([(False, "down"), (False, "still down"), (False, "down"), (True, "HTTP 200")])
            with patch("dev_infra.watchdog.send_ops_notification", side_effect=lambda *a, **kw: notifs2.append({"msg": a[0], **kw})):
                w1 = watchdog.run_check(repo2, now_ts=3000.0, prober=lambda u, t: next(probes))
                w2 = watchdog.run_check(repo2, now_ts=3060.0, prober=lambda u, t: next(probes))
            self.assertEqual(w1["state"], "restart_failed")
            self.assertEqual(w2["state"], "restarted_healthy")
            self.assertEqual(notifs2, [])

    def test_deploy_watcher_retries_verify_before_blocking_and_notifying(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))

            repo = root / "app"
            _git(root, "clone", str(origin), str(repo))
            _git(repo, "checkout", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "repo": "example-owner/app",
                        "paths": {
                            "worktree_root": str(root / "app-work"),
                            "data_root": str(root / "app-data"),
                        },
                        "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                        "ops": {
                            "health_url": "http://127.0.0.1:9998/health",
                            "start_command": ["python3", "-c", "print('reloaded')"],
                            "app_reload_paths": ["src/"],
                            "manual_reload_paths": ["configs/"],
                            "auto_file_incidents": True,
                        },
                    }
                ),
                encoding="utf-8",
            )
            (repo / "README.md").write_text("v1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1")
            _git(repo, "push", "-u", "origin", "main")

            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "README.md").write_text("v2\n", encoding="utf-8")
            _git(pusher, "add", "README.md")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            notifs: list[dict] = []
            incidents_filed: list[dict] = []

            def hook(cfg, **kw):
                incidents_filed.append(kw)
                return {"action": "created", "issue_number": 77}

            # Sub-case (a): fail once, succeed on poll 2 -> pulled with 0 alerts
            verify_seq = iter([(False, "flake"), (True, "ok")])
            with (
                patch("dev_infra.deploy_watcher.run_verify", side_effect=lambda *a, **kw: next(verify_seq)),
                patch("dev_infra.deploy_watcher.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                p1 = deploy_watcher.run_poll(repo, now=daytime, incident_hook=hook)
                p2 = deploy_watcher.run_poll(repo, now=daytime, incident_hook=hook)
            self.assertEqual(p1["state"], "deferred_retry")
            self.assertEqual(p1["reason"], "verify_failed")
            self.assertEqual(p1["attempt"], 1)
            self.assertFalse(p1["notified"])
            self.assertEqual(p2["state"], "pulled")
            self.assertEqual(notifs, [])
            self.assertEqual(incidents_filed, [])

            # Sub-case (b): fail twice -> blocks SHA, sends 1 urgent alert, calls incident_hook(notify=False)
            (pusher / "README.md").write_text("v3\n", encoding="utf-8")
            _git(pusher, "add", "README.md")
            _git(pusher, "commit", "-m", "v3")
            _git(pusher, "push", "origin", "main")

            with (
                patch("dev_infra.deploy_watcher.run_verify", return_value=(False, "broken")),
                patch("dev_infra.deploy_watcher.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                b1 = deploy_watcher.run_poll(repo, now=daytime, incident_hook=hook)
                b2 = deploy_watcher.run_poll(repo, now=daytime, incident_hook=hook)
                b3 = deploy_watcher.run_poll(repo, now=daytime, incident_hook=hook)
            self.assertEqual(b1["state"], "deferred_retry")
            self.assertEqual(b2["state"], "verify_failed")
            self.assertEqual(b2["attempts"], 2)
            self.assertEqual(b3["state"], "blocked_sha")
            self.assertEqual(len(notifs), 1)
            self.assertEqual(notifs[0]["severity"], "urgent")
            self.assertEqual(len(incidents_filed), 1)
            self.assertIs(incidents_filed[0]["notify"], False)

            # Rollback also calls incident_hook with notify=False
            (pusher / "src").mkdir(exist_ok=True)
            (pusher / "src/app.py").write_text("v = 4\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v4")
            _git(pusher, "push", "origin", "main")
            with (
                patch("dev_infra.deploy_watcher.run_verify", return_value=(True, "ok")),
                patch("dev_infra.deploy_watcher.send_ops_notification", side_effect=lambda *a, **kw: notifs.append({"msg": a[0], **kw})),
            ):
                rb = deploy_watcher.run_poll(
                    repo,
                    now=daytime,
                    prober=lambda u, t: (False, "HTTP 503"),
                    incident_hook=hook,
                    health_retry_delay=0.0,
                )
            self.assertEqual(rb["state"], "rolled_back")
            self.assertEqual(len(notifs), 2)
            self.assertEqual(len(incidents_filed), 2)
            self.assertIs(incidents_filed[1]["notify"], False)

    def test_live_checkout_and_project_init(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            proj = root / "new-app"
            written = init_project.scaffold_project(
                proj,
                project="new-app",
                repo_slug="example-owner/new-app",
                owner="example-owner",
                with_local_plugin=True,
            )
            self.assertTrue((proj / ".dev-infra.json").is_file())
            self.assertTrue((proj / ".github/workflows/pr-auto-merge.yml").is_file())
            self.assertTrue((proj / ".agents/plugins.json").is_file())
            self.assertGreaterEqual(len(written), 6)

            _git(proj, "init", "-b", "main")
            _git(proj, "config", "user.name", "Synthetic")
            _git(proj, "config", "user.email", "dev@example.invalid")
            _git(proj, "add", ".")
            _git(proj, "commit", "-m", "init")

            live_dir = root / "new-app-live"
            init_res = live_checkout.init_live_checkout(proj, target_dir=live_dir)
            self.assertTrue(init_res["status"]["independent_clone"])

            agents_dir = root / "LaunchAgents"
            write_launch_agent_plist(
                agents_dir / "org.new-app.deploy.plist",
                {"Label": "org.new-app.deploy", "ProgramArguments": ["devkit", "deploy-watcher", "run", "--repo", str(proj)]},
            )
            mig = live_checkout.migrate_launch_agents(
                proj,
                live_dir,
                labels=["org.new-app.deploy"],
                agents_dir=agents_dir,
                apply=True,
            )
            self.assertEqual(mig["agents"][0]["status"], "migrated")
            updated_plist = plistlib.loads((agents_dir / "org.new-app.deploy.plist").read_bytes())
            self.assertIn(str(live_dir), updated_plist["ProgramArguments"])

    def test_migrate_launch_agents_rewrites_wrappers_and_refuses_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            proj = root / "demo-svc"
            proj.mkdir()
            live_dir = root / "live-svc"
            live_dir.mkdir()
            home_dir = root / "home"
            agents_dir = home_dir / "Library/LaunchAgents"
            (proj / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "demo-svc",
                        "paths": {"data_root": str(root / "demo-data")},
                        "ops": {"launchd_prefix": "org.demo-svc"},
                    }
                ),
                encoding="utf-8",
            )
            deploy_plist = deploy_watcher.install_launch_agent(
                proj,
                devkit_bin="/opt/dev-infra/bin/devkit",
                agents_dir=agents_dir,
                home=home_dir,
            )
            watchdog_plist = watchdog.install_launch_agent(
                proj,
                devkit_bin="/opt/dev-infra/bin/devkit",
                agents_dir=agents_dir,
                home=home_dir,
            )
            deploy_wrapper = Path(plistlib.loads(deploy_plist.read_bytes())["ProgramArguments"][0])
            watchdog_wrapper = Path(plistlib.loads(watchdog_plist.read_bytes())["ProgramArguments"][0])

            # Dry-run reports would_migrate without mutating wrappers
            plan = live_checkout.migrate_launch_agents(
                proj,
                live_dir,
                labels=["org.demo-svc.deploy", "org.demo-svc.watchdog"],
                agents_dir=agents_dir,
                apply=False,
            )
            self.assertEqual([a["status"] for a in plan["agents"]], ["would_migrate", "would_migrate"])
            self.assertEqual([a["wrapper_status"] for a in plan["agents"]], ["would_migrate", "would_migrate"])
            self.assertEqual(plan["agents"][0]["wrapper"], str(deploy_wrapper))
            self.assertEqual(plan["agents"][1]["wrapper"], str(watchdog_wrapper))
            self.assertIn(str(proj), deploy_wrapper.read_text(encoding="utf-8"))
            self.assertIn(str(proj), watchdog_wrapper.read_text(encoding="utf-8"))

            # Apply rewrites both wrappers atomically with 0755 mode
            applied = live_checkout.migrate_launch_agents(
                proj,
                live_dir,
                labels=["org.demo-svc.deploy", "org.demo-svc.watchdog"],
                agents_dir=agents_dir,
                apply=True,
            )
            self.assertEqual([a["status"] for a in applied["agents"]], ["migrated", "migrated"])
            self.assertEqual([a["wrapper_status"] for a in applied["agents"]], ["migrated", "migrated"])
            for wrapper in (deploy_wrapper, watchdog_wrapper):
                text = wrapper.read_text(encoding="utf-8")
                self.assertIn(str(live_dir), text)
                self.assertNotIn(str(proj), text)
                self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode), 0o755)

            # Re-running sees both unchanged
            rerun = live_checkout.migrate_launch_agents(
                proj,
                live_dir,
                labels=["org.demo-svc.deploy", "org.demo-svc.watchdog"],
                agents_dir=agents_dir,
                apply=False,
            )
            self.assertEqual([a["status"] for a in rerun["agents"]], ["unchanged", "unchanged"])
            self.assertEqual([a["wrapper_status"] for a in rerun["agents"]], ["unchanged", "unchanged"])

            # Symlinked wrapper must raise StorageError without mutating plist
            sym_wrapper = home_dir / ".local/bin/demo-svc-sym.sh"
            sym_target = root / "real-wrapper.sh"
            write_exec_wrapper(sym_target, ["/opt/dev-infra/bin/devkit", "watchdog", "run", "--repo", str(proj)])
            sym_wrapper.symlink_to(sym_target)
            sym_plist = agents_dir / "org.demo-svc.sym.plist"
            write_launch_agent_plist(
                sym_plist,
                {
                    "Label": "org.demo-svc.sym",
                    "ProgramArguments": [str(sym_wrapper)],
                    "WorkingDirectory": str(proj),
                },
            )
            with self.assertRaises(StorageError):
                live_checkout.migrate_launch_agents(
                    proj,
                    live_dir,
                    labels=["org.demo-svc.sym"],
                    agents_dir=agents_dir,
                    apply=True,
                )
            self.assertEqual(plistlib.loads(sym_plist.read_bytes())["WorkingDirectory"], str(proj))

    def test_watchdog_start_timeout_consumes_budget_and_notifies_urgent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "paths": {"data_root": str(root / "svc-data")},
                        "ops": {
                            "health_url": "http://127.0.0.1:9999/health",
                            "start_command": ["python3", "-c", "print('hang')"],
                            "restart_timeout_seconds": 5,
                            "max_restarts_per_window": 1,
                        },
                    }
                ),
                encoding="utf-8",
            )
            out_file = root / "relay.json"
            relay = root / "json-relay.py"
            relay.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                f"open({str(out_file)!r}, 'w', encoding='utf-8').write(sys.stdin.read())\n",
                encoding="utf-8",
            )
            os.chmod(relay, 0o700)
            cfg_file = root / "ops-notify.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "enabled": True,
                        "channel": "telegram",
                        "format": "json",
                        "command": str(relay),
                        "quiet_hours_start": "00:00",
                        "quiet_hours_end": "23:59",
                        "timezone": "UTC",
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(cfg_file, 0o600)

            def _timeout_runner(cmd, **kwargs):
                if cmd and cmd[0] == "python3":
                    raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 5))
                return subprocess.run(cmd, **kwargs)

            with ops_notify.scoped_notify_context(config_path=cfg_file, project="svc"):
                r1 = watchdog.run_check(
                    repo,
                    now_ts=10000.0,
                    prober=lambda u, t: (False, "down"),
                    runner=_timeout_runner,
                )
            self.assertEqual(r1["state"], "restart_failed")
            self.assertEqual(r1["returncode"], -1)
            self.assertEqual(r1["recent_restarts"], 1)
            self.assertTrue(r1["notified"])
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["severity"], "urgent")
            self.assertFalse(payload["silent"])

            # Budget was consumed by the timed-out restart
            r2 = watchdog.run_check(repo, now_ts=10050.0, prober=lambda u, t: (False, "down"))
            self.assertEqual(r2["state"], "attention_required")
            self.assertEqual(r2["reason"], "restart_budget_exhausted")

    def test_resolve_health_ca_file_explicit_auto_and_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            data_root = root / "svc-data"
            outside = root / "outside"
            repo.mkdir()
            (data_root / "config").mkdir(parents=True)
            outside.mkdir()
            cert = data_root / "config" / "localhost.crt"
            cert.write_text("dummy-cert", encoding="utf-8")
            ext_cert = outside / "ext.crt"
            ext_cert.write_text("dummy-ext", encoding="utf-8")

            def _write_cfg(ops: dict) -> config.ProjectConfig:
                (repo / ".dev-infra.json").write_text(
                    json.dumps(
                        {
                            "project": "svc",
                            "paths": {"worktree_root": str(root / "work"), "data_root": str(data_root)},
                            "ops": ops,
                        }
                    ),
                    encoding="utf-8",
                )
                return config.load_project_config(repo)

            # Auto-discover loopback HTTPS CA under data_root
            cfg = _write_cfg({"health_url": "https://127.0.0.1:8443/health"})
            self.assertEqual(watchdog.resolve_health_ca_file(cfg), cert)

            # Reject non-loopback HTTPS host
            cfg_remote = _write_cfg({"health_url": "https://example.invalid:8443/health"})
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg_remote))

            # Explicit relative health_ca_file resolves against data_root
            cfg_exp = _write_cfg({"health_url": "https://example.invalid/health", "health_ca_file": "config/localhost.crt"})
            self.assertEqual(watchdog.resolve_health_ca_file(cfg_exp), cert)

            # Reject symlinked explicit health_ca_file
            sym_exp = data_root / "config" / "sym.crt"
            sym_exp.symlink_to(ext_cert)
            cfg_sym_exp = _write_cfg({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": "config/sym.crt"})
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg_sym_exp))

            # Reject symlinked auto-discovered cert
            cert.unlink()
            cert.symlink_to(ext_cert)
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg))

            # Reject parent-directory symlink traversal outside data_root (auto and explicit)
            sym_exp.unlink()
            cert.unlink()
            (data_root / "config").rmdir()
            (data_root / "config").symlink_to(outside)
            (outside / "localhost.crt").write_text("dummy", encoding="utf-8")
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg))
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg_exp))

            # Missing explicit health_ca_file returns None
            cfg_missing = _write_cfg({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": "missing.crt"})
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg_missing))

            # Valid explicit absolute health_ca_file resolves directly
            cfg_abs = _write_cfg({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": str(ext_cert)})
            self.assertEqual(watchdog.resolve_health_ca_file(cfg_abs), ext_cert)

            # Reject explicit absolute health_ca_file with symlinked parent directory
            sym_parent = root / "sym-parent"
            sym_parent.symlink_to(outside)
            cfg_abs_sym_parent = _write_cfg(
                {"health_url": "https://127.0.0.1:8443/health", "health_ca_file": str(sym_parent / "ext.crt")}
            )
            self.assertIsNone(watchdog.resolve_health_ca_file(cfg_abs_sym_parent))

    def test_health_ca_file_config_validation_and_parsing(self) -> None:
        with self.assertRaises(config.ConfigError):
            config.validate_host_defaults_payload({"ops": {"health_ca_file": "config/localhost.crt"}})

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "svc"
            data_root = root / "svc-data"
            repo.mkdir()
            (data_root / "config").mkdir(parents=True)
            cert = data_root / "config" / "localhost.crt"
            cert.write_text("dummy-cert", encoding="utf-8")
            ext_cert = root / "ext.crt"
            ext_cert.write_text("dummy-ext", encoding="utf-8")
            fake_home = root / "fake-home"
            (fake_home / "certs").mkdir(parents=True)

            def _load(ops: dict) -> config.ProjectConfig:
                (repo / ".dev-infra.json").write_text(
                    json.dumps(
                        {
                            "project": "svc",
                            "paths": {"worktree_root": str(root / "work"), "data_root": str(data_root)},
                            "ops": ops,
                        }
                    ),
                    encoding="utf-8",
                )
                return config.load_project_config(repo)

            # Whitespace-only and empty string yield None and preserve auto-discovery
            for blank in ("   ", ""):
                cfg_blank = _load({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": blank})
                self.assertIsNone(cfg_blank.ops.health_ca_file)
                self.assertEqual(watchdog.resolve_health_ca_file(cfg_blank), cert)

            # Non-string values raise ConfigError
            for bad_val in (True, 123, ["config/localhost.crt"]):
                with self.assertRaises(config.ConfigError):
                    _load({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": bad_val})

            # Absolute path preserved without resolving symlinks
            cfg_abs = _load({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": str(ext_cert)})
            self.assertEqual(cfg_abs.ops.health_ca_file, ext_cert)

            # Tilde path expands against HOME
            with patch.dict(os.environ, {"HOME": str(fake_home)}):
                cfg_tilde = _load({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": "~/certs/ca.crt"})
            self.assertEqual(cfg_tilde.ops.health_ca_file, fake_home / "certs" / "ca.crt")

    def test_default_prober_ca_wiring_and_fail_closed(self) -> None:
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            data_root = root / "svc-data"
            (data_root / "config").mkdir(parents=True)
            cert = data_root / "config" / "localhost.crt"
            cert.write_text("dummy-cert", encoding="utf-8")

            # watchdog.run_check and smoke.run_smoke default prober=None wiring
            repo = root / "svc"
            repo.mkdir()
            def _write_svc_cfg(ops: dict) -> None:
                (repo / ".dev-infra.json").write_text(
                    json.dumps(
                        {
                            "project": "svc",
                            "paths": {"worktree_root": str(root / "work"), "data_root": str(data_root)},
                            "ops": ops,
                        }
                    ),
                    encoding="utf-8",
                )

            _write_svc_cfg({"health_url": "https://127.0.0.1:8443/health"})
            with patch("dev_infra.watchdog.probe_health_url", return_value=(True, "HTTP 200")) as mock_probe:
                wd_ok = watchdog.run_check(repo, dry_run=True)
                self.assertEqual(wd_ok["state"], "healthy")
                mock_probe.assert_called_once_with("https://127.0.0.1:8443/health", timeout=3.0, ca_file=cert)

                mock_probe.reset_mock()
                sm_ok = smoke.run_smoke(repo)
                self.assertTrue(sm_ok["ok"])
                self.assertEqual(sm_ok["mode"], "health_url")
                mock_probe.assert_called_once_with("https://127.0.0.1:8443/health", timeout=3.0, ca_file=cert)

            # Fail closed on missing explicit health_ca_file
            _write_svc_cfg({"health_url": "https://127.0.0.1:8443/health", "health_ca_file": "missing.crt"})
            with patch("dev_infra.watchdog.probe_health_url", return_value=(True, "HTTP 200")) as mock_probe:
                wd_bad = watchdog.run_check(repo, dry_run=True)
                mock_probe.assert_not_called()
                self.assertEqual(wd_bad["state"], "dry_run_unhealthy")
                self.assertIn("invalid_health_ca_file", wd_bad["detail"])

                sm_bad = smoke.run_smoke(repo)
                mock_probe.assert_not_called()
                self.assertFalse(sm_bad["ok"])
                self.assertIn("invalid_health_ca_file", sm_bad["detail"])

            # deploy_watcher.run_poll default prober=None wiring and fail-closed rollback
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))
            app = root / "app"
            app_data = root / "app-data"
            (app_data / "config").mkdir(parents=True)
            app_cert = app_data / "config" / "localhost.crt"
            app_cert.write_text("dummy-cert", encoding="utf-8")
            _git(root, "clone", str(origin), str(app))
            _git(app, "checkout", "-b", "main")
            _git(app, "config", "user.name", "Synthetic")
            _git(app, "config", "user.email", "dev@example.invalid")
            base_cfg = {
                "project": "app",
                "paths": {"worktree_root": str(root / "app-work"), "data_root": str(app_data)},
                "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                "ops": {
                    "health_url": "https://127.0.0.1:8443/health",
                    "start_command": ["python3", "-c", "print('reloaded')"],
                    "app_reload_paths": ["src/"],
                },
            }
            (app / ".dev-infra.json").write_text(json.dumps(base_cfg), encoding="utf-8")
            (app / "src").mkdir()
            (app / "src/app.py").write_text("v = 1\n", encoding="utf-8")
            _git(app, "add", ".")
            _git(app, "commit", "-m", "v1")
            _git(app, "push", "-u", "origin", "main")

            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "src/app.py").write_text("v = 2\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            with patch("dev_infra.watchdog.probe_health_url", return_value=(True, "HTTP 200")) as mock_probe:
                dp_ok = deploy_watcher.run_poll(app, now=daytime, health_retries=1, health_retry_delay=0.0)
                self.assertEqual(dp_ok["state"], "reloaded")
                mock_probe.assert_called_once_with("https://127.0.0.1:8443/health", timeout=3.0, ca_file=app_cert)

            bad_cfg = json.loads(json.dumps(base_cfg))
            bad_cfg["ops"]["health_ca_file"] = "missing.crt"
            (pusher / ".dev-infra.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            _git(pusher, "add", ".dev-infra.json")
            _git(pusher, "commit", "-m", "configure missing ca")
            _git(pusher, "push", "origin", "main")
            _git(app, "pull", "--ff-only", "origin", "main")
            (pusher / "src/app.py").write_text("v = 3\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v3")
            _git(pusher, "push", "origin", "main")

            with patch("dev_infra.watchdog.probe_health_url", return_value=(True, "HTTP 200")) as mock_probe:
                dp_bad = deploy_watcher.run_poll(app, now=daytime, health_retries=1, health_retry_delay=0.0)
                mock_probe.assert_not_called()
                self.assertEqual(dp_bad["state"], "rolled_back")
                self.assertIn("invalid_health_ca_file", dp_bad["health"])

    def test_probe_health_url_uses_ca_file_and_catches_invalid_pem(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad_ca = Path(tmp).resolve() / "bad.crt"
            bad_ca.write_text("not-a-valid-pem", encoding="utf-8")

            ok, detail = watchdog.probe_health_url("https://127.0.0.1:8443/health", ca_file=bad_ca)
            self.assertFalse(ok)
            self.assertTrue(detail)

            fake_ctx = object()
            class _FakeResp:
                status = 200
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    return False

            seen: dict = {}
            class _FakeOpener:
                def open(self, req, timeout=3.0):
                    seen["url"] = req.full_url
                    seen["timeout"] = timeout
                    return _FakeResp()

            def _fake_build_opener(*handlers):
                seen["handlers"] = handlers
                return _FakeOpener()

            with (
                patch("dev_infra.watchdog.ssl.create_default_context", return_value=fake_ctx) as mock_ctx,
                patch("dev_infra.watchdog.urllib.request.build_opener", side_effect=_fake_build_opener),
            ):
                ok2, detail2 = watchdog.probe_health_url("https://127.0.0.1:8443/health", timeout=2.5, ca_file=bad_ca)
            self.assertTrue(ok2)
            self.assertEqual(detail2, "HTTP 200")
            mock_ctx.assert_called_once_with(cafile=str(bad_ca))
            self.assertEqual(seen["url"], "https://127.0.0.1:8443/health")
            self.assertEqual(seen["timeout"], 2.5)
            self.assertTrue(any(isinstance(h, watchdog.urllib.request.HTTPSHandler) and h._context is fake_ctx for h in seen["handlers"]))


if __name__ == "__main__":
    unittest.main()
