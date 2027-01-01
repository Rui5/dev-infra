"""Tests for idle-time Proactive Scout worker and host-wide fleet autopilot."""

from __future__ import annotations

from collections import namedtuple
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import plistlib
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import autofix_worker, autopilot, fleet, scout


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class ScoutAndAutopilotTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_ext = os.environ.get("DEV_INFRA_DISABLE_EXTERNAL_NOTIFY")
        self._old_desk = os.environ.get("DEV_INFRA_DISABLE_DESKTOP_NOTIFY")
        os.environ["DEV_INFRA_DISABLE_EXTERNAL_NOTIFY"] = "1"
        os.environ["DEV_INFRA_DISABLE_DESKTOP_NOTIFY"] = "1"
        usage = namedtuple("usage", ["total", "used", "free"])(100 * 1024**3, 10 * 1024**3, 90 * 1024**3)
        for target, kwargs in (
            ("dev_infra.scout.shutil.disk_usage", {"return_value": usage}),
            ("dev_infra.scout._in_quiet_window", {"return_value": False}),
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

    def _setup_repo(self, base: Path, name: str = "app", **extra_autofix) -> Path:
        repo = base / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        autofix = {
            "scout_enabled": True,
            "scout_interval_hours": 12,
            "scout_max_issues_per_day": 2,
            "scout_max_open_issues": 2,
        }
        autofix.update(extra_autofix)
        (repo / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": name,
                    "repo": f"example-owner/{name}",
                    "allowed_authors": ["owner1"],
                    "paths": {"worktree_root": str(base / f"{name}-work"), "data_root": str(base / f"{name}-data")},
                    "autofix": autofix,
                    "ops": {"health_url": "http://127.0.0.1:9999/health"},
                }
            ),
            encoding="utf-8",
        )
        (repo / "docs").mkdir()
        (repo / "docs/PRD.md").write_text("# PRD\nShip clean CLI.\n", encoding="utf-8")
        (repo / "docs/ROADMAP.md").write_text("# Roadmap\n", encoding="utf-8")
        (repo / "docs/DECISIONS.md").write_text("# Decisions\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo.resolve()

    def test_scout_read_only_dedupe_scrub_labels_cooldown_and_caps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._setup_repo(Path(tmp).resolve())
            t0 = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            created: list[list[str]] = []
            secret = "gh" + "p_" + "S" * 24
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok(
                            json.dumps(
                                [{"number": 1, "title": "Already Filed", "state": "CLOSED", "labels": []}]
                            ),
                            cmd_list,
                        )
                    if cmd_list[1:3] == ["issue", "create"]:
                        created.append(cmd_list)
                        return _ok(f"https://github.com/example-owner/app/issues/{10 + len(created)}\n", cmd_list)
                if head == "agy":
                    return _ok(
                        json.dumps(
                            {
                                "proposals": [
                                    {"title": "Already Filed", "body": "dup", "kind": "fix", "risk": "low"},
                                    {"title": "Leaked Secret", "body": f"tok={secret}", "kind": "fix", "risk": "low"},
                                    {"title": "Add edge case test", "body": "Acceptance criteria: pass", "kind": "feature", "risk": "low"},
                                    {"title": "Auth refactor", "body": "change auth", "kind": "feature", "risk": "high"},
                                ],
                                "summary": "ok",
                            }
                        ),
                        cmd_list,
                    )
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                res = scout.run_once(repo, now=t0, runner=fake_runner)
            self.assertEqual(res["state"], "idle")
            self.assertEqual(res["created_issues"], [])
            self.assertEqual(created, [])

            # Now test clean proposals with exact label mapping + daily cap + cooldown
            created.clear()
            t1 = t0 + timedelta(hours=13)

            def fake_clean_runner(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh":
                    if cmd_list[1:3] == ["issue", "list"]:
                        return _ok("[]", cmd_list)
                    if cmd_list[1:3] == ["issue", "create"]:
                        created.append(cmd_list)
                        return _ok(f"https://github.com/example-owner/app/issues/{20 + len(created)}\n", cmd_list)
                if head == "agy":
                    return _ok(
                        json.dumps(
                            {
                                "proposals": [
                                    {"title": "Small fix", "body": "fix edge case", "kind": "fix", "risk": "low"},
                                    {"title": "Risky migration", "body": "schema", "kind": "feature", "risk": "high"},
                                ]
                            }
                        ),
                        cmd_list,
                    )
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                r_ok = scout.run_once(repo, now=t1, runner=fake_clean_runner)
            self.assertEqual(r_ok["state"], "filed")
            self.assertEqual(r_ok["created_issues"], [21, 22])
            self.assertIn("auto:scout", created[0])
            self.assertIn("risk:low", created[0])
            self.assertIn("auto:ready", created[0])
            self.assertIn("auto:scout", created[1])
            self.assertIn("risk:high", created[1])
            self.assertIn("auto:design", created[1])

            # Cooldown blocks immediate re-run
            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                r_cd = scout.run_once(repo, now=t1 + timedelta(hours=1), runner=fake_clean_runner)
            self.assertEqual(r_cd["reason"], "cooldown")

            # Daily cap blocks forced re-run same day
            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                r_cap = scout.run_once(repo, force=True, now=t1 + timedelta(hours=1), runner=fake_clean_runner)
            self.assertEqual(r_cap["reason"], "daily_cap_reached")

            # Backlog-not-idle deferral on next day
            def fake_busy_gh(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                if Path(cmd_list[0]).name == "gh" and cmd_list[1:3] == ["issue", "list"]:
                    return _ok(
                        json.dumps(
                            [
                                {"number": 1, "title": "A", "state": "OPEN", "labels": [{"name": "auto:ready"}]},
                                {"number": 2, "title": "B", "state": "OPEN", "labels": [{"name": "auto:design"}]},
                            ]
                        ),
                        cmd_list,
                    )
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                r_busy = scout.run_once(repo, now=t1 + timedelta(days=1), runner=fake_busy_gh)
            self.assertEqual(r_busy["reason"], "backlog_not_idle")

            # Editing a file inside read-only scout worktree raises SafetyViolation
            def fake_mutating_agy(cmd, cwd=None, check=False, capture_output=True, text=True, env=None, timeout=None):
                cmd_list = [str(c) for c in cmd]
                head = Path(cmd_list[0]).name
                if head == "gh" and cmd_list[1:3] == ["issue", "list"]:
                    return _ok("[]", cmd_list)
                if head == "agy":
                    assert cwd is not None
                    (Path(cwd) / "dirty.txt").write_text("nope\n", encoding="utf-8")
                    return _ok(json.dumps({"proposals": []}), cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=True)

            with patch("dev_infra.scout.resolve_gh_bin", return_value="gh"):
                with self.assertRaises(autofix_worker.SafetyViolation):
                    scout.run_once(repo, force=True, now=t1 + timedelta(days=2), runner=fake_mutating_agy)

    def test_autopilot_discover_cycle_and_launch_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            alpha = self._setup_repo(root, "alpha")
            beta = self._setup_repo(root, "beta")
            # Create dirs that must be skipped by discover_projects
            for suffix in ("-work", "-worker", "-live", "-data"):
                skipped = root / f"alpha{suffix}"
                skipped.mkdir()
                (skipped / ".dev-infra.json").write_text("{}", encoding="utf-8")
                (skipped / ".git").mkdir()

            # Point alpha's live_checkout to alpha-live (with .git dir) so autopilot prefers it for ops
            (root / "alpha-live/.git").mkdir(parents=True, exist_ok=True)
            cfg_a = json.loads((alpha / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_a["paths"]["live_checkout"] = str(root / "alpha-live")
            (alpha / ".dev-infra.json").write_text(json.dumps(cfg_a), encoding="utf-8")

            discovered = autopilot.discover_projects(root)
            self.assertEqual([d["project"] for d in discovered], ["alpha", "beta"])

            reg = root / "cfg/projects.json"
            state_dir = root / "cfg/state"
            fleet.register_project(alpha, registry_path=reg)
            fleet.register_project(beta, registry_path=reg)

            seen_deploy_targets: dict[str, str] = {}

            def fake_dispatch(repo_root, **kw):
                if Path(repo_root).name == "alpha":
                    raise RuntimeError("transient github error")
                return {"dispatched": None, "state": "idle"}

            def fake_deploy(target, **kw):
                seen_deploy_targets[Path(target).name] = str(target)
                return {"state": "up_to_date"}

            def fake_watchdog(target, **kw):
                return {"state": "healthy"}

            res = autopilot.run_fleet_cycle(
                registry_path=reg,
                state_dir=state_dir,
                dispatch_fn=fake_dispatch,
                deploy_fn=fake_deploy,
                watchdog_fn=fake_watchdog,
                self_update_fn=None,
            )
            self.assertEqual(res["projects_checked"], 2)
            by_proj = {r["project"]: r for r in res["results"]}
            self.assertIn("dispatch_error", by_proj["alpha"])
            self.assertEqual(by_proj["alpha"]["ops_target"], str(root / "alpha-live"))
            self.assertEqual(by_proj["alpha"]["deploy"]["state"], "up_to_date")
            self.assertEqual(by_proj["alpha"]["watchdog"]["state"], "healthy")
            self.assertEqual(by_proj["beta"]["dispatch"]["state"], "idle")
            self.assertEqual(by_proj["beta"]["ops_target"], str(beta))
            self.assertEqual(by_proj["beta"]["deploy"], {"state": "skipped", "reason": "no_live_service"})
            self.assertEqual(by_proj["beta"]["watchdog"]["state"], "healthy")

            # External LaunchAgent plists (e.g. evermind) skip autopilot deploy/watchdog.
            agents_iso = root / "home-iso/Library/LaunchAgents"
            agents_iso.mkdir(parents=True)
            (agents_iso / "org.evermind.deploy.plist").write_text("plist", encoding="utf-8")
            (agents_iso / "org.evermind.watchdog.plist").write_text("plist", encoding="utf-8")
            evermind = self._setup_repo(root, "evermind")
            (root / "evermind-live/.git").mkdir(parents=True, exist_ok=True)
            cfg_e = json.loads((evermind / ".dev-infra.json").read_text(encoding="utf-8"))
            cfg_e["paths"]["live_checkout"] = str(root / "evermind-live")
            cfg_e["ops"]["launchd_prefix"] = "org.evermind"
            (evermind / ".dev-infra.json").write_text(json.dumps(cfg_e), encoding="utf-8")
            reg_e = root / "cfg/evermind.json"
            fleet.register_project(evermind, registry_path=reg_e)
            called_ops: list[str] = []
            res_e = autopilot.run_fleet_cycle(
                registry_path=reg_e,
                state_dir=state_dir,
                agents_dir=agents_iso,
                dispatch_fn=lambda *a, **kw: {"state": "idle"},
                deploy_fn=lambda *a, **kw: (called_ops.append("deploy") or {"state": "up_to_date"}),
                watchdog_fn=lambda *a, **kw: (called_ops.append("watchdog") or {"state": "healthy"}),
                self_update_fn=None,
            )
            self.assertEqual(called_ops, [])
            ev_res = res_e["results"][0]
            self.assertEqual(ev_res["deploy"], {"state": "skipped", "reason": "external_launch_agent"})
            self.assertEqual(ev_res["watchdog"], {"state": "skipped", "reason": "external_launch_agent"})

            # Config validation: optional bool rejected if non-bool, and non-inheritable in host defaults.
            from dev_infra.config import ConfigError, load_project_config, validate_host_defaults_payload

            with self.assertRaises(ConfigError):
                validate_host_defaults_payload({"ops": {"autopilot_manage_deploy": False}})
            with self.assertRaises(ConfigError):
                validate_host_defaults_payload({"ops": {"autopilot_manage_watchdog": True}})
            bad_cfg = json.loads((evermind / ".dev-infra.json").read_text(encoding="utf-8"))
            bad_cfg["ops"]["autopilot_manage_deploy"] = "false"
            (evermind / ".dev-infra.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_project_config(evermind, use_host_defaults=False)

            # Explicit bool override re-enables deploy despite external plist.
            bad_cfg["ops"]["autopilot_manage_deploy"] = True
            bad_cfg["ops"]["autopilot_manage_watchdog"] = False
            (evermind / ".dev-infra.json").write_text(json.dumps(bad_cfg), encoding="utf-8")
            called_ops.clear()
            res_exp = autopilot.run_fleet_cycle(
                registry_path=reg_e,
                state_dir=state_dir,
                agents_dir=agents_iso,
                dispatch_fn=lambda *a, **kw: {"state": "idle"},
                deploy_fn=lambda *a, **kw: (called_ops.append("deploy") or {"state": "up_to_date"}),
                watchdog_fn=lambda *a, **kw: (called_ops.append("watchdog") or {"state": "healthy"}),
                self_update_fn=None,
            )
            self.assertEqual(called_ops, ["deploy"])
            self.assertEqual(res_exp["results"][0]["watchdog"], {"state": "skipped", "reason": "explicit_disabled"})

            # install_launch_agent dry_run writes nothing
            home = root / "home"
            agents = home / "Library/LaunchAgents"
            dry = autopilot.install_launch_agent(devkit_bin="/usr/bin/true", agents_dir=agents, home=home, dry_run=True)
            self.assertFalse(Path(dry["plist"]).exists())
            self.assertFalse(Path(dry["wrapper"]).exists())

            # load=False writes plist + wrapper without calling launchctl
            calls: list[list[str]] = []

            def fake_launchctl(cmd, check=False, capture_output=True, text=True):
                calls.append([str(c) for c in cmd])
                return _ok("", cmd)

            no_load = autopilot.install_launch_agent(
                devkit_bin="/usr/bin/true",
                agents_dir=agents,
                home=home,
                load=False,
                runner=fake_launchctl,
            )
            self.assertFalse(no_load["loaded"])
            self.assertEqual(calls, [])
            plist_data = plistlib.loads(Path(no_load["plist"]).read_bytes())
            self.assertEqual(plist_data["Label"], autopilot.AUTOPILOT_LABEL)

            # load=True invokes bootout + bootstrap
            loaded = autopilot.install_launch_agent(
                devkit_bin="/usr/bin/true",
                agents_dir=agents,
                home=home,
                load=True,
                runner=fake_launchctl,
            )
            self.assertTrue(loaded["loaded"])
            self.assertTrue(any("bootout" in c for c in calls))
            self.assertTrue(any("bootstrap" in c for c in calls))

            # uninstall_launch_agent removes files and invokes bootout when unload=True
            calls.clear()
            un = autopilot.uninstall_launch_agent(agents_dir=agents, home=home, unload=True, runner=fake_launchctl)
            self.assertTrue(un["unloaded"])
            self.assertTrue(un["removed_plist"])
            self.assertTrue(un["removed_wrapper"])

    def test_sync_clean_dev_infra_checkout_states_and_dry_run_skips_fetch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            seed = root / "seed"
            clone = root / "dev-infra"
            _git(root, "init", "--bare", "-b", "main", str(origin))
            _git(root, "clone", str(origin), str(seed))
            _git(seed, "config", "user.name", "Synthetic")
            _git(seed, "config", "user.email", "dev@example.invalid")
            (seed / "f.txt").write_text("v1\n", encoding="utf-8")
            _git(seed, "add", "f.txt")
            _git(seed, "commit", "-m", "v1")
            _git(seed, "push", "-u", "origin", "main")
            _git(root, "clone", str(origin), str(clone))
            _git(clone, "config", "user.name", "Synthetic")
            _git(clone, "config", "user.email", "dev@example.invalid")

            # Advance origin/main to v2
            (seed / "f.txt").write_text("v2\n", encoding="utf-8")
            _git(seed, "commit", "-am", "v2")
            _git(seed, "push", "origin", "main")
            _git(clone, "fetch", "origin", "main")

            # dry_run must NOT call git fetch
            seen_cmds: list[list[str]] = []
            real_run = subprocess.run
            def _recording_runner(cmd, **kw):
                seen_cmds.append([str(c) for c in cmd])
                return real_run(cmd, **kw)

            dry = autopilot.sync_clean_dev_infra_checkout(clone, dry_run=True, runner=_recording_runner)
            self.assertEqual(dry["state"], "would_update")
            self.assertFalse(any("fetch" in c for c in seen_cmds))

            # dirty checkout skips
            (clone / "dirty.txt").write_text("x\n", encoding="utf-8")
            self.assertEqual(autopilot.sync_clean_dev_infra_checkout(clone)["reason"], "dirty")
            (clone / "dirty.txt").unlink()

            # off-main branch skips
            _git(clone, "checkout", "-b", "feat/other")
            self.assertEqual(autopilot.sync_clean_dev_infra_checkout(clone)["reason"], "not_on_main")
            _git(clone, "checkout", "main")

            # clean ff-only main updates
            upd = autopilot.sync_clean_dev_infra_checkout(clone)
            self.assertEqual(upd["state"], "updated")
            self.assertEqual((clone / "f.txt").read_text(encoding="utf-8"), "v2\n")
            self.assertEqual(autopilot.sync_clean_dev_infra_checkout(clone)["state"], "up_to_date")

            # linked worktree (.git file instead of .git directory) skips
            wt_dir = root / "dev-infra-wt"
            _git(clone, "worktree", "add", "-b", "wt-branch", str(wt_dir), "HEAD")
            self.assertTrue((wt_dir / ".git").is_file())
            self.assertEqual(
                autopilot.sync_clean_dev_infra_checkout(wt_dir),
                {"state": "skipped", "reason": "not_primary_checkout"},
            )

            # diverged main skips
            (clone / "local.txt").write_text("local\n", encoding="utf-8")
            _git(clone, "add", "local.txt")
            _git(clone, "commit", "-m", "local")
            (seed / "f.txt").write_text("v3\n", encoding="utf-8")
            _git(seed, "commit", "-am", "v3")
            _git(seed, "push", "origin", "main")
            self.assertEqual(autopilot.sync_clean_dev_infra_checkout(clone)["reason"], "diverged")

    def test_run_fleet_cycle_self_update_integration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            alpha = self._setup_repo(root, "alpha")
            reg = root / "cfg/projects.json"
            state_dir = root / "cfg/state"
            fleet.register_project(alpha, registry_path=reg)

            # Case 1: updated recorded in summary and persisted status.json
            upd_payload = {"state": "updated", "from": "11111111", "to": "22222222"}
            res_upd = autopilot.run_fleet_cycle(
                registry_path=reg,
                state_dir=state_dir,
                skip_ops=True,
                dispatch_fn=lambda *a, **kw: {"state": "idle"},
                self_update_fn=lambda **kw: upd_payload,
            )
            self.assertEqual(res_upd["state"], "ok")
            self.assertEqual(res_upd["self_update"], upd_payload)
            status_disk = autopilot.read_status(state_dir)
            self.assertEqual(status_disk["self_update"], upd_payload)

            # Case 2: would_update recorded during dry_run=True
            seen_dry: list[bool] = []
            would_payload = {"state": "would_update", "from": "11111111", "to": "22222222"}

            def _would_upd(**kw):
                seen_dry.append(bool(kw.get("dry_run")))
                return would_payload

            res_dry = autopilot.run_fleet_cycle(
                registry_path=reg,
                state_dir=state_dir,
                skip_ops=True,
                dry_run=True,
                dispatch_fn=lambda *a, **kw: {"state": "idle"},
                self_update_fn=_would_upd,
            )
            self.assertEqual(seen_dry, [True])
            self.assertEqual(res_dry["state"], "dry_run")
            self.assertEqual(res_dry["self_update"], would_payload)

            # Case 3: self_update_fn exception is isolated and dispatch still runs
            dispatched: list[str] = []

            def _boom(**kw):
                raise RuntimeError("self-update failed")

            res_err = autopilot.run_fleet_cycle(
                registry_path=reg,
                state_dir=state_dir,
                skip_ops=True,
                dispatch_fn=lambda r, **kw: (dispatched.append(Path(r).name) or {"state": "idle"}),
                self_update_fn=_boom,
            )
            self.assertEqual(res_err["state"], "ok")
            self.assertNotIn("self_update", res_err)
            self.assertEqual(dispatched, ["alpha"])

            # Case 4: self_update_fn=None disables self-update without invoking runner
            def _fail_runner(*args, **kwargs):
                raise AssertionError("runner must not be called")

            res_none = autopilot.run_fleet_cycle(
                registry_path=reg,
                state_dir=state_dir,
                skip_ops=True,
                dispatch_fn=lambda *a, **kw: {"state": "idle"},
                self_update_fn=None,
                runner=_fail_runner,
            )
            self.assertEqual(res_none["state"], "ok")
            self.assertNotIn("self_update", res_none)


if __name__ == "__main__":
    unittest.main()
