"""Red-phase unit tests reproducing PermissionError crashes on sandboxed host config paths."""

from __future__ import annotations

from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
import errno
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Iterator, Optional
import unittest
from unittest.mock import patch

from dev_infra import auto_heal, commit_safety, config, decisions, fleet, ops_notify
from dev_infra.config import (
    ConfigError,
    DEFAULT_HOST_DEFAULTS_PATH,
    OpsConfig,
    ProjectPaths,
    default_config_for_repo,
    load_host_defaults,
    load_project_config,
    write_host_defaults,
)

_ORIG_EXISTS = Path.exists
_ORIG_IS_SYMLINK = Path.is_symlink

_MANAGED_ENV_VARS = (
    "DEV_INFRA_DISABLE_HOST_DEFAULTS",
    "DEV_INFRA_DEFAULTS_PATH",
    "DEV_INFRA_DISABLE_DECISIONS_API",
    "GEMINI_API_KEY",
    "DEV_INFRA_DECISIONS_CONFIG",
    "DEV_INFRA_DISABLE_EXTERNAL_NOTIFY",
    "DEV_INFRA_OPS_NOTIFY_CONFIG",
)


@contextmanager
def _deny_path_probes(
    blocked_path: Path,
    *,
    deny_exists: bool = True,
    deny_is_symlink: bool = True,
    exists_result: Optional[bool] = None,
    is_symlink_result: Optional[bool] = None,
) -> Iterator[None]:
    """Patch Path.exists/Path.is_symlink to fail with EPERM only for blocked_path."""
    target = str(blocked_path)

    def fake_exists(self: Path) -> bool:
        if str(self) == target:
            if deny_exists:
                raise PermissionError(errno.EPERM, "Operation not permitted", str(self))
            if exists_result is not None:
                return exists_result
        return _ORIG_EXISTS(self)

    def fake_is_symlink(self: Path) -> bool:
        if str(self) == target:
            if deny_is_symlink:
                raise PermissionError(errno.EPERM, "Operation not permitted", str(self))
            if is_symlink_result is not None:
                return is_symlink_result
        return _ORIG_IS_SYMLINK(self)

    with patch.object(Path, "exists", fake_exists), patch.object(Path, "is_symlink", fake_is_symlink):
        yield


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class SandboxPermissionErrorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._saved_env = {key: os.environ.get(key) for key in _MANAGED_ENV_VARS}
        for key in _MANAGED_ENV_VARS:
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        for key, old in self._saved_env.items():
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def test_load_host_defaults_implicit_permission_error_returns_empty(self) -> None:
        with _deny_path_probes(DEFAULT_HOST_DEFAULTS_PATH, deny_exists=True, deny_is_symlink=False):
            self.assertEqual(load_host_defaults(), {})

        with _deny_path_probes(
            DEFAULT_HOST_DEFAULTS_PATH,
            deny_exists=False,
            exists_result=False,
            deny_is_symlink=True,
        ):
            self.assertEqual(load_host_defaults(), {})

        with _deny_path_probes(
            DEFAULT_HOST_DEFAULTS_PATH,
            deny_exists=False,
            exists_result=True,
            deny_is_symlink=False,
            is_symlink_result=False,
        ), patch.object(
            config,
            "read_private",
            side_effect=PermissionError(errno.EPERM, "Operation not permitted", str(DEFAULT_HOST_DEFAULTS_PATH)),
        ):
            self.assertEqual(load_host_defaults(), {})

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "demo"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "demo", "repo": "example-owner/demo"}),
                encoding="utf-8",
            )
            with _deny_path_probes(DEFAULT_HOST_DEFAULTS_PATH, deny_exists=True, deny_is_symlink=True):
                cfg = load_project_config(repo, require_file=True)
            self.assertEqual(cfg.project, "demo")
            self.assertEqual(cfg.repo, "example-owner/demo")

    def test_load_host_defaults_explicit_and_security_errors_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            blocked_path = root / "cfg/blocked-defaults.json"
            repo = root / "demo"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "demo", "repo": "example-owner/demo"}),
                encoding="utf-8",
            )

            # Explicit arg with PermissionError fails closed with ConfigError
            with _deny_path_probes(blocked_path, deny_exists=True, deny_is_symlink=True):
                with self.assertRaises(ConfigError):
                    load_host_defaults(explicit=blocked_path)
                with self.assertRaises(ConfigError):
                    load_project_config(repo, require_file=True, host_defaults_path=blocked_path)

            # DEV_INFRA_DEFAULTS_PATH env override with PermissionError fails closed with ConfigError
            os.environ["DEV_INFRA_DEFAULTS_PATH"] = str(blocked_path)
            try:
                with _deny_path_probes(blocked_path, deny_exists=True, deny_is_symlink=True):
                    with self.assertRaises(ConfigError):
                        load_host_defaults()
            finally:
                os.environ.pop("DEV_INFRA_DEFAULTS_PATH", None)

            # 0644 file fails closed for explicit and implicit lookups
            bad_mode_path = root / "cfg/bad-mode.json"
            write_host_defaults({"guards": {"allow_worktree_dev_commands": True}}, explicit=bad_mode_path)
            os.chmod(bad_mode_path, 0o644)
            with self.assertRaises(ConfigError):
                load_host_defaults(explicit=bad_mode_path)
            with patch.object(config, "DEFAULT_HOST_DEFAULTS_PATH", bad_mode_path):
                with self.assertRaises(ConfigError):
                    load_host_defaults()

            # Symlink fails closed for explicit and implicit lookups
            os.chmod(bad_mode_path, 0o600)
            link_path = root / "cfg/link.json"
            link_path.symlink_to(bad_mode_path)
            with self.assertRaises(ConfigError):
                load_host_defaults(explicit=link_path)
            with patch.object(config, "DEFAULT_HOST_DEFAULTS_PATH", link_path):
                with self.assertRaises(ConfigError):
                    load_host_defaults()

            # Malformed 0600 JSON fails closed for explicit and implicit lookups
            malformed_path = root / "cfg/malformed.json"
            malformed_path.write_text("{not-json", encoding="utf-8")
            os.chmod(malformed_path, 0o600)
            with self.assertRaises(ConfigError):
                load_host_defaults(explicit=malformed_path)
            with patch.object(config, "DEFAULT_HOST_DEFAULTS_PATH", malformed_path):
                with self.assertRaises(ConfigError):
                    load_host_defaults()

    def test_decisions_load_api_key_permission_error_degrades_cleanly(self) -> None:
        with _deny_path_probes(decisions.DEFAULT_CONFIG_PATH, deny_exists=True, deny_is_symlink=False):
            key, reason = decisions.load_api_key()
        self.assertIsNone(key)
        self.assertIn(reason, {"permission_denied", "unconfigured"})

        with _deny_path_probes(
            decisions.DEFAULT_CONFIG_PATH,
            deny_exists=False,
            exists_result=False,
            deny_is_symlink=True,
        ):
            key, reason = decisions.load_api_key()
        self.assertIsNone(key)
        self.assertIn(reason, {"permission_denied", "unconfigured"})

    def test_ops_notify_load_config_permission_error_returns_none(self) -> None:
        with _deny_path_probes(ops_notify.DEFAULT_CONFIG_PATH, deny_exists=True, deny_is_symlink=False):
            self.assertIsNone(ops_notify.load_ops_notify_config())

        with _deny_path_probes(
            ops_notify.DEFAULT_CONFIG_PATH,
            deny_exists=False,
            exists_result=False,
            deny_is_symlink=True,
        ):
            self.assertIsNone(ops_notify.load_ops_notify_config())

        with tempfile.TemporaryDirectory() as tmp:
            blocked = Path(tmp).resolve() / "ops-notify.json"
            with _deny_path_probes(blocked, deny_exists=True, deny_is_symlink=True):
                self.assertIsNone(ops_notify.load_ops_notify_config(explicit=blocked))

    def test_auto_heal_should_autopilot_manage_ops_permission_error_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "sandboxsvc"
            live = root / "sandboxsvc-live"
            agents_dir = root / "LaunchAgents"
            repo.mkdir()
            (live / ".git").mkdir(parents=True)
            agents_dir.mkdir()

            cfg = replace(
                default_config_for_repo(repo),
                paths=ProjectPaths(
                    worktree_root=root / "sandboxsvc-work",
                    worker_checkout=None,
                    live_checkout=live,
                    data_root=root / "sandboxsvc-data",
                ),
                ops=OpsConfig(
                    launchd_prefix="org.sandboxsvc",
                    health_url="http://127.0.0.1:9000/health",
                ),
            )

            for kind in ("deploy", "watchdog"):
                plist_path = agents_dir / f"org.sandboxsvc.{kind}.plist"
                with _deny_path_probes(plist_path, deny_exists=True, deny_is_symlink=False):
                    self.assertEqual(
                        auto_heal.should_autopilot_manage_ops(cfg, kind=kind, agents_dir=agents_dir),
                        (False, "launch_agents_unreadable"),
                    )

    def test_fleet_defaults_show_permission_error_reports_cleanly(self) -> None:
        for deny_exists, exists_result, deny_is_symlink in (
            (True, None, False),
            (False, False, True),
        ):
            buf = io.StringIO()
            with _deny_path_probes(
                DEFAULT_HOST_DEFAULTS_PATH,
                deny_exists=deny_exists,
                exists_result=exists_result,
                deny_is_symlink=deny_is_symlink,
            ), redirect_stdout(buf):
                rc = fleet.main(["defaults", "show", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["path"], str(DEFAULT_HOST_DEFAULTS_PATH))
            self.assertEqual(payload["defaults"], {})
            self.assertTrue(payload.get("readable") is False or payload.get("exists") is False)

    def test_commit_safety_tracked_succeeds_when_implicit_host_defaults_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve() / "demo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Synthetic")
            _git(repo, "config", "user.email", "dev@example.invalid")
            (repo / ".dev-infra.json").write_text(
                json.dumps({"project": "demo", "repo": "example-owner/demo"}),
                encoding="utf-8",
            )
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "init")

            with _deny_path_probes(DEFAULT_HOST_DEFAULTS_PATH, deny_exists=True, deny_is_symlink=True):
                findings = commit_safety.scan_repository(repo, mode="tracked")
            self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
