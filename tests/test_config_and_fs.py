"""Tests for config loading, path matching, and hardened fs primitives."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from dev_infra.config import ConfigError, default_config_for_repo, load_project_config, matches_any_path
from dev_infra.fs import (
    LockBusy,
    StorageError,
    atomic_private_json,
    exclusive_lock,
    is_lock_held,
    private_directory,
    read_private,
    write_exec_wrapper,
    write_launch_agent_plist,
)


class ConfigAndFsTests(unittest.TestCase):
    def test_load_project_config_defaults_and_custom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "demo-app"
            repo.mkdir()
            cfg = load_project_config(repo)
            self.assertEqual(cfg.project, "demo-app")
            self.assertFalse(cfg.guards.protect_main_checkout)

            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "demo-app",
                        "repo": "example-owner/demo-app",
                        "allowed_authors": ["example-owner"],
                        "high_risk_paths": ["AGENTS.md", "configs/"],
                        "verify": {"tier0": ["python3", "-V"], "tier1": ["python3", "-m", "unittest"]},
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_project_config(repo, require_file=True)
            self.assertEqual(loaded.repo, "example-owner/demo-app")
            self.assertTrue(loaded.guards.protect_main_checkout)
            self.assertTrue(matches_any_path("configs/app.json", loaded.high_risk_paths))
            self.assertFalse(matches_any_path("src/app.py", loaded.high_risk_paths))

    def test_invalid_config_raises(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "bad"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(json.dumps({"repo": "not-a-slug"}), encoding="utf-8")
            with self.assertRaises(ConfigError):
                load_project_config(repo, require_file=True)

    def test_private_storage_rejects_symlinks_and_git_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            data_dir = root / "app-data/logs"
            private_directory(data_dir)
            self.assertEqual(stat.S_IMODE(data_dir.stat().st_mode), 0o700)

            target = data_dir / "state.json"
            atomic_private_json(target, {"ok": True})
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            self.assertEqual(json.loads(read_private(target)), {"ok": True})

            link = data_dir / "link.json"
            link.symlink_to(target)
            with self.assertRaises(StorageError):
                read_private(link)

            git_repo = root / "repo"
            git_repo.mkdir()
            (git_repo / ".git").mkdir()
            with self.assertRaises(StorageError):
                private_directory(git_repo / "sub")

    def test_exclusive_lock_and_launch_agent_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            lock_path = root / "state/job.lock"
            with exclusive_lock(lock_path):
                self.assertTrue(is_lock_held(lock_path))
                with self.assertRaises(LockBusy):
                    with exclusive_lock(lock_path):
                        pass
            self.assertFalse(is_lock_held(lock_path))

            wrapper = write_exec_wrapper(root / "bin/run.sh", ["/usr/bin/python3", "-V"])
            self.assertTrue(os.access(wrapper, os.X_OK))
            wrapper_text = wrapper.read_text(encoding="utf-8")
            self.assertIn(
                'export PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"',
                wrapper_text,
            )
            self.assertLess(wrapper_text.index("export PATH="), wrapper_text.index("\nexec "))
            plist = write_launch_agent_plist(root / "agents/org.demo.plist", {"Label": "org.demo"})
            self.assertTrue(plist.is_file())


if __name__ == "__main__":
    unittest.main()
