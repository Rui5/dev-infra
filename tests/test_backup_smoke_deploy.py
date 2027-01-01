"""Tests for backup (SQLite online snapshot + log rotation), deploy lifecycle hooks, and smoke."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import tempfile
import unittest

from dev_infra import backup, deploy_watcher, smoke
from dev_infra.fs import StorageError, private_directory


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class BackupSmokeDeployTests(unittest.TestCase):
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

    def test_backup_sqlite_wal_retention_and_log_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "app"
            repo.mkdir()
            data_root = root / "app-data"
            db_path = data_root / "canonical/ledger.sqlite3"
            private_directory(db_path.parent)
            with sqlite3.connect(db_path) as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("CREATE TABLE t (v INTEGER)")
                conn.execute("INSERT INTO t VALUES (42)")
                conn.commit()
            os.chmod(db_path, 0o600)

            log_dir = data_root / "logs/watchdog"
            private_directory(log_dir)
            big_log = log_dir / "launchd.out.log"
            big_log.write_text("x" * 2048, encoding="utf-8")
            os.chmod(big_log, 0o600)

            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "paths": {"data_root": str(data_root)},
                        "ops": {
                            "pre_deploy_snapshot_dbs": ["canonical/ledger.sqlite3"],
                            "backup_retention_count": 2,
                            "max_log_bytes": 512,
                        },
                    }
                ),
                encoding="utf-8",
            )

            for i in (1, 2, 3):
                ts = datetime(2026, 6, i, 10, 0, tzinfo=timezone.utc)
                res = backup.run_backup(repo, now=ts)
                self.assertEqual(res["state"], "ok")
                self.assertEqual(len(res["snapshots"]), 1)

            sched_root = data_root / "backups/scheduled"
            kept = sorted(p.name for p in sched_root.iterdir() if p.is_dir())
            self.assertEqual(len(kept), 2)
            self.assertTrue((log_dir / "launchd.out.log.1").is_file())
            self.assertEqual(big_log.stat().st_size, 0)
            self.assertEqual(stat.S_IMODE(big_log.stat().st_mode), 0o600)

            # Symlinked log file must fail closed
            sym = log_dir / "launchd.err.log"
            sym.symlink_to(big_log)
            with self.assertRaises(StorageError):
                backup.rotate_service_logs(data_root / "logs", max_bytes=100)

    def test_deploy_watcher_snapshots_and_restores_db_on_failed_migration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))
            repo = root / "app"
            _git(root, "clone", str(origin), str(repo))
            _git(repo, "checkout", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")

            data_root = root / "app-data"
            db_path = data_root / "canonical/app.sqlite3"
            private_directory(db_path.parent)
            with sqlite3.connect(db_path) as conn:
                conn.execute("CREATE TABLE items (v TEXT)")
                conn.execute("INSERT INTO items VALUES ('good')")
                conn.commit()
            os.chmod(db_path, 0o600)

            # Failing migration corrupts DB then exits nonzero -> rollback must restore 'good'
            migrate_script = repo / "scripts/migrate.py"
            migrate_script.parent.mkdir(parents=True)
            migrate_script.write_text(
                "import sqlite3, sys\n"
                f"c = sqlite3.connect({str(db_path)!r})\n"
                "c.execute(\"UPDATE items SET v='corrupt'\")\n"
                "c.commit()\n"
                "c.close()\n"
                "sys.exit(1)\n",
                encoding="utf-8",
            )
            (repo / "src").mkdir()
            (repo / "src/app.py").write_text("v = 1\n", encoding="utf-8")
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "paths": {
                            "worktree_root": str(root / "app-work"),
                            "data_root": str(data_root),
                        },
                        "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                        "ops": {
                            "build_command": ["python3", "-c", "print('built')"],
                            "migrate_command": ["python3", str(migrate_script)],
                            "pre_deploy_snapshot_dbs": ["canonical/app.sqlite3"],
                            "start_command": ["python3", "-c", "print('started')"],
                            "app_reload_paths": ["src/"],
                            "manual_reload_paths": ["AGENTS.md"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1")
            _git(repo, "push", "-u", "origin", "main")

            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "src/app.py").write_text("v = 2\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            res = deploy_watcher.run_poll(repo, now=daytime)
            self.assertEqual(res["state"], "rolled_back")
            self.assertEqual(res["reason"], "migrate_failed")
            self.assertEqual(res["restored_snapshots"], 1)
            self.assertEqual((repo / "src/app.py").read_text(encoding="utf-8"), "v = 1\n")
            with sqlite3.connect(db_path) as conn:
                val = conn.execute("SELECT v FROM items").fetchone()[0]
            self.assertEqual(val, "good")

    def test_deploy_watcher_start_timeout_rolls_back_and_rebuilds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))
            repo = root / "app"
            _git(root, "clone", str(origin), str(repo))
            _git(repo, "checkout", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")

            build_cmd = ["python3", "-c", "print('built')"]
            start_cmd = ["python3", "-c", "print('started')"]
            (repo / "src").mkdir()
            (repo / "src/app.py").write_text("v = 1\n", encoding="utf-8")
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
                            "build_command": build_cmd,
                            "start_command": start_cmd,
                            "health_url": "http://127.0.0.1:9998/health",
                            "app_reload_paths": ["src/"],
                            "manual_reload_paths": ["AGENTS.md"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1")
            _git(repo, "push", "-u", "origin", "main")
            v1_sha = subprocess.run(
                ["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True
            ).stdout.strip()

            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "src/app.py").write_text("v = 2\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            events: list[str] = []
            start_calls = 0

            def _runner(cmd, **kwargs):
                nonlocal start_calls
                if cmd[:3] == ["git", "reset", "--hard"]:
                    events.append(f"reset:{cmd[3]}")
                elif cmd == build_cmd:
                    events.append("build")
                elif cmd == start_cmd:
                    start_calls += 1
                    events.append(f"start:{start_calls}")
                    if start_calls == 1:
                        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs.get("timeout", 1))
                return subprocess.run(cmd, **kwargs)

            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            res = deploy_watcher.run_poll(repo, now=daytime, runner=_runner)
            self.assertEqual(res["state"], "rolled_back")
            self.assertEqual(res["reason"], "start_timeout")
            self.assertEqual(res["restored_sha"], v1_sha)
            self.assertEqual((repo / "src/app.py").read_text(encoding="utf-8"), "v = 1\n")

            reset_idx = events.index(f"reset:{v1_sha}")
            self.assertEqual(events[reset_idx + 1 :], ["build", "start:2"])

    def test_deploy_watcher_health_probe_retries_succeed_on_second_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            origin = root / "origin.git"
            _git(root, "init", "-b", "main", "--bare", str(origin))
            repo = root / "app"
            _git(root, "clone", str(origin), str(repo))
            _git(repo, "checkout", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")

            (repo / "src").mkdir()
            (repo / "src/app.py").write_text("v = 1\n", encoding="utf-8")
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
                            "start_command": ["python3", "-c", "print('started')"],
                            "health_url": "http://127.0.0.1:9998/health",
                            "app_reload_paths": ["src/"],
                            "manual_reload_paths": ["AGENTS.md"],
                        },
                    }
                ),
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "v1")
            _git(repo, "push", "-u", "origin", "main")

            pusher = root / "pusher"
            _git(root, "clone", "-b", "main", str(origin), str(pusher))
            _git(pusher, "config", "user.name", "Synthetic")
            _git(pusher, "config", "user.email", "dev@example.invalid")
            (pusher / "src/app.py").write_text("v = 2\n", encoding="utf-8")
            _git(pusher, "add", "src/app.py")
            _git(pusher, "commit", "-m", "v2")
            _git(pusher, "push", "origin", "main")

            probes = iter([(False, "starting"), (True, "HTTP 200")])
            probe_count = 0
            sleeps: list[float] = []

            def _prober(_u: str, _t: float) -> tuple[bool, str]:
                nonlocal probe_count
                probe_count += 1
                return next(probes)

            daytime = datetime(2026, 6, 1, 18, 0, tzinfo=timezone.utc)
            res = deploy_watcher.run_poll(
                repo,
                now=daytime,
                prober=_prober,
                health_retries=3,
                health_retry_delay=0.25,
                sleep_fn=sleeps.append,
            )
            self.assertEqual(res["state"], "reloaded")
            self.assertEqual(res["health"], "HTTP 200")
            self.assertEqual(probe_count, 2)
            self.assertEqual(sleeps, [0.25])
            self.assertEqual((repo / "src/app.py").read_text(encoding="utf-8"), "v = 2\n")

    def test_smoke_runs_configured_command_with_ephemeral_data_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "svc"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "svc",
                        "verify": {
                            "smoke": [
                                "python3",
                                "-c",
                                (
                                    "import os, pathlib; "
                                    "assert pathlib.Path(os.environ['DEV_INFRA_SMOKE_DATA_DIR']).is_dir(); "
                                    "assert os.environ.get('TZ') == 'UTC'; "
                                    "assert os.environ.get('GIT_CONFIG_GLOBAL') == os.devnull"
                                ),
                            ]
                        },
                    }
                ),
                encoding="utf-8",
            )
            ok = smoke.run_smoke(repo)
            self.assertTrue(ok["ok"])
            self.assertEqual(ok["mode"], "command")

            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "svc", "verify": {"smoke": ["python3", "-c", "raise SystemExit(2)"]}}),
                encoding="utf-8",
            )
            bad = smoke.run_smoke(repo)
            self.assertFalse(bad["ok"])

            seen_timeouts: list[int] = []

            def _spy_runner(cmd, **kw):
                seen_timeouts.append(kw["timeout"])
                return subprocess.CompletedProcess(cmd, 0, "ok", "")

            spy_res = smoke.run_smoke(repo, runner=_spy_runner)
            self.assertTrue(spy_res["ok"])
            self.assertEqual(seen_timeouts, [120])


if __name__ == "__main__":
    unittest.main()
