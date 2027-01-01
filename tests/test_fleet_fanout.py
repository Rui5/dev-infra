"""Tests for host defaults, floating v1 tag CI workflow, and fleet fan-out sync."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dev_infra import fleet, fleet_sync, init_project
from dev_infra.config import (
    ConfigError,
    load_host_defaults,
    load_project_config,
    starter_host_defaults,
    write_host_defaults,
)


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class HostDefaultsTests(unittest.TestCase):
    def setUp(self) -> None:
        self._old_disable = os.environ.get("DEV_INFRA_DISABLE_HOST_DEFAULTS")
        self._old_path = os.environ.get("DEV_INFRA_DEFAULTS_PATH")
        os.environ.pop("DEV_INFRA_DISABLE_HOST_DEFAULTS", None)
        os.environ.pop("DEV_INFRA_DEFAULTS_PATH", None)

    def tearDown(self) -> None:
        for key, old in (
            ("DEV_INFRA_DISABLE_HOST_DEFAULTS", self._old_disable),
            ("DEV_INFRA_DEFAULTS_PATH", self._old_path),
        ):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old

    def test_inheritance_repo_overrides_partial_nested_merge_and_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            defaults_file = root / "cfg/defaults.json"
            payload = {
                "guards": {"allow_worktree_dev_commands": True},
                "autofix": {
                    "tier2_auto_ship": True,
                    "tier3_auto_ship": True,
                    "phase_models": {"green": "host-green", "review": "host-review"},
                },
                "decisions": {"enabled": True, "model": "gemini-decision-2"},
                "sync": {"infra_ref": "Rui5/dev-infra@v1"},
            }
            write_host_defaults(payload, explicit=defaults_file)
            self.assertEqual(stat.S_IMODE(defaults_file.stat().st_mode), 0o600)

            repo = root / "app"
            repo.mkdir()
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "repo": "example-owner/app",
                        "autofix": {
                            "tier2_auto_ship": False,
                            "phase_models": {"green": "repo-green"},
                        },
                    }
                ),
                encoding="utf-8",
            )
            cfg = load_project_config(repo, host_defaults_path=defaults_file)
            self.assertFalse(cfg.autofix.tier2_auto_ship)
            self.assertTrue(cfg.autofix.tier3_auto_ship)
            self.assertEqual(cfg.autofix.phase_models["green"], "repo-green")
            self.assertEqual(cfg.autofix.phase_models["review"], "host-review")
            self.assertTrue(cfg.decisions.enabled)
            self.assertEqual(cfg.sync.infra_ref, "Rui5/dev-infra@v1")

            # inherit_host_defaults: false opts out cleanly
            (repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "app",
                        "repo": "example-owner/app",
                        "inherit_host_defaults": False,
                    }
                ),
                encoding="utf-8",
            )
            opt_out_cfg = load_project_config(repo, host_defaults_path=defaults_file)
            self.assertFalse(opt_out_cfg.autofix.tier3_auto_ship)
            self.assertFalse(opt_out_cfg.decisions.enabled)

            # Unconfigured repo (no .dev-infra.json) never inherits host defaults
            unconf = root / "legacy"
            unconf.mkdir()
            legacy_cfg = load_project_config(unconf, host_defaults_path=defaults_file)
            self.assertFalse(legacy_cfg.autofix.tier2_auto_ship)
            self.assertFalse(legacy_cfg.decisions.enabled)

            # DEV_INFRA_DISABLE_HOST_DEFAULTS=1 disables loading even when explicit path exists
            os.environ["DEV_INFRA_DISABLE_HOST_DEFAULTS"] = "1"
            self.assertEqual(load_host_defaults(defaults_file), {})

    def test_host_defaults_security_and_key_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            starter_path = root / "cfg/defaults.json"
            starter = starter_host_defaults()
            write_host_defaults(starter, explicit=starter_path)
            loaded = load_host_defaults(starter_path)
            self.assertEqual(loaded["decisions"]["model"], "gemini-decision-2")

            # Non-0600 file fails closed
            os.chmod(starter_path, 0o644)
            with self.assertRaises(ConfigError):
                load_host_defaults(starter_path)

            # Symlink fails closed
            os.chmod(starter_path, 0o600)
            link_path = root / "cfg/link.json"
            link_path.symlink_to(starter_path)
            with self.assertRaises(ConfigError):
                load_host_defaults(link_path)

            # Forbidden section
            with self.assertRaises(ConfigError):
                write_host_defaults({"paths": {"data_root": "/tmp/x"}}, explicit=root / "cfg/bad1.json")

            # Forbidden repo-specific subkey
            with self.assertRaises(ConfigError):
                write_host_defaults({"ops": {"health_url": "http://127.0.0.1:9999"}}, explicit=root / "cfg/bad2.json")
            with self.assertRaises(ConfigError):
                write_host_defaults({"guards": {"sensitive_path_segments": [".env"]}}, explicit=root / "cfg/bad3.json")
            with self.assertRaises(ConfigError):
                write_host_defaults({"sync": {"skip_files": [".github/workflows/tier0-ci.yml"]}}, explicit=root / "cfg/bad4.json")


class FloatV1WorkflowTests(unittest.TestCase):
    def test_float_v1_workflow_guards_and_least_privilege(self) -> None:
        wf = Path(__file__).resolve().parents[1] / ".github/workflows/float-v1-tag.yml"
        self.assertTrue(wf.is_file())
        text = wf.read_text(encoding="utf-8")
        self.assertIn("branches: [main]", text)
        self.assertIn("cancel-in-progress: false", text)
        self.assertIn("needs: verify", text)
        self.assertIn("github.ref == 'refs/heads/main'", text)
        self.assertIn("origin_main", text)
        self.assertIn("merge-base --is-ancestor", text)
        self.assertNotIn("${{ github.event", text)
        # verify job is read-only; float-v1 job gets contents: write
        verify_part, _, float_part = text.partition("\n  float-v1:")
        self.assertIn("contents: read", verify_part)
        self.assertNotIn("contents: write", verify_part)
        self.assertIn("contents: write", float_part)


class FleetSyncTests(unittest.TestCase):
    def _init_repo(
        self,
        base: Path,
        name: str,
        *,
        cfg: dict,
        files: dict[str, str] | None = None,
    ) -> Path:
        repo = base / name
        repo.mkdir(parents=True, exist_ok=True)
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        (repo / ".dev-infra.json").write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
        for rel, content in (files or {}).items():
            dest = repo / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        return repo.resolve()

    def test_drift_detection_preserves_verify_handles_roadmap_self_infra_and_opt_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            defaults_file = root / "cfg/defaults.json"
            write_host_defaults(
                {"autofix": {"tier2_auto_ship": True, "tier3_auto_ship": True}},
                explicit=defaults_file,
            )

            # Outdated downstream repo without roadmap, custom verify_command
            app = self._init_repo(
                root,
                "app",
                cfg={
                    "project": "app",
                    "repo": "example-owner/app",
                    "allowed_authors": ["owner1"],
                    "paths": {
                        "worktree_root": str(root / "app-work"),
                        "data_root": str(root / "app-data"),
                    },
                    "verify": {"tier0": ["python3", "-c", "print('ok')"]},
                },
                files={
                    ".github/workflows/tier0-ci.yml": (
                        "name: Tier 0 CI\n"
                        "jobs:\n"
                        "  tier0-ci:\n"
                        "    uses: Rui5/dev-infra/.github/workflows/reusable-tier0-ci.yml@v1\n"
                        "    with:\n"
                        '      verify_command: "python3 scripts/custom.py && python3 -m unittest"\n'
                    ),
                    ".github/workflows/pr-auto-merge.yml": "name: Old\n",
                },
            )
            drift = fleet_sync.compute_repo_drift(app, host_defaults_path=defaults_file)
            self.assertEqual(drift["state"], "drifted")
            drifted_paths = {d["path"]: d["status"] for d in drift["drifted_files"]}
            self.assertEqual(drifted_paths[".github/workflows/pr-commands.yml"], "missing")
            self.assertEqual(drifted_paths[".github/PULL_REQUEST_TEMPLATE.md"], "missing")
            self.assertEqual(drifted_paths[".github/workflows/pr-auto-merge.yml"], "modified")
            self.assertNotIn(".github/workflows/sync-roadmap-issues.yml", drifted_paths)

            app_cfg = load_project_config(app, host_defaults_path=defaults_file)
            desired = fleet_sync.desired_managed_files(app_cfg)
            self.assertIn("python3 scripts/custom.py && python3 -m unittest", desired[".github/workflows/tier0-ci.yml"])
            self.assertIn("enable_tier2_auto_ship: true", desired[".github/workflows/pr-auto-merge.yml"])
            self.assertIn("enable_tier3_auto_ship: true", desired[".github/workflows/pr-auto-merge.yml"])
            self.assertNotIn("post_merge_workflow:", desired[".github/workflows/pr-auto-merge.yml"])

            # Self-infra repo preserves tier0-ci.yml and uses local ./.github/workflows/
            self_repo = self._init_repo(
                root,
                "dev-infra",
                cfg={
                    "project": "dev-infra",
                    "repo": "Rui5/dev-infra",
                    "allowed_authors": ["Rui5"],
                    "paths": {
                        "worktree_root": str(root / "dev-infra-work"),
                        "data_root": str(root / "dev-infra-data"),
                    },
                },
            )
            self_cfg = load_project_config(self_repo, host_defaults_path=defaults_file)
            self_desired = fleet_sync.desired_managed_files(self_cfg, infra_ref="Rui5/dev-infra@v1")
            self.assertNotIn(".github/workflows/tier0-ci.yml", self_desired)
            self.assertIn("./.github/workflows/reusable-pr-auto-merge.yml", self_desired[".github/workflows/pr-auto-merge.yml"])
            self.assertIn("post_merge_workflow: float-v1-tag.yml", self_desired[".github/workflows/pr-auto-merge.yml"])
            self.assertIn("./.github/workflows/reusable-pr-commands.yml", self_desired[".github/workflows/pr-commands.yml"])

            # sync.enabled: false opts out; sync.skip_files omits specific paths
            opted_out = self._init_repo(
                root,
                "opted-out",
                cfg={"project": "opted-out", "repo": "example-owner/opted-out", "sync": {"enabled": False}},
            )
            self.assertEqual(fleet_sync.compute_repo_drift(opted_out, host_defaults_path=defaults_file)["state"], "opted_out")

            skipped = self._init_repo(
                root,
                "skipped",
                cfg={
                    "project": "skipped",
                    "repo": "example-owner/skipped",
                    "sync": {"skip_files": [".github/workflows/pr-commands.yml"]},
                },
            )
            skip_desired = fleet_sync.desired_managed_files(load_project_config(skipped, host_defaults_path=defaults_file))
            self.assertNotIn(".github/workflows/pr-commands.yml", skip_desired)

    def test_sync_fleet_apply_rerun_dirty_labels_open_pr_and_status_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            reg = root / "cfg/projects.json"
            ports_reg = root / "cfg/ports.json"
            defaults_file = root / "cfg/defaults.json"
            write_host_defaults({"autofix": {"tier2_auto_ship": True}}, explicit=defaults_file)

            repo = self._init_repo(
                root,
                "svc",
                cfg={
                    "project": "svc",
                    "repo": "example-owner/svc",
                    "allowed_authors": ["owner1"],
                    "paths": {
                        "worktree_root": str(root / "svc-work"),
                        "data_root": str(root / "svc-data"),
                    },
                    "verify": {"tier0": ["python3", "-c", "print('ok')"]},
                },
            )
            fleet.register_project(repo, registry_path=reg)

            # Fleet status reports workflow_drift accurately
            rows = fleet.collect_fleet_status(registry_path=reg, ports_path=ports_reg, offline=True)
            self.assertGreater(rows[0]["workflow_drift"], 0)
            self.assertIn("DRIFT", fleet.format_fleet_table(rows))

            # Apply offline creates linked worktree and commits while primary stays untouched
            primary_head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            report = fleet_sync.sync_fleet(
                registry_path=reg,
                apply=True,
                offline=True,
                host_defaults_path=defaults_file,
            )
            self.assertFalse(fleet_sync.has_errors(report))
            res = report["results"][0]
            self.assertEqual(res["state"], "synced_worktree")
            wt_path = Path(res["worktree"])
            self.assertTrue((wt_path / ".github/workflows/pr-auto-merge.yml").is_file())
            self.assertFalse((repo / ".github/workflows/pr-auto-merge.yml").exists())
            primary_head_after = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
            self.assertEqual(primary_head, primary_head_after)

            # Re-run detects already_synced
            rerun = fleet_sync.sync_repo(
                repo,
                apply=True,
                offline=True,
                host_defaults_path=defaults_file,
            )
            self.assertEqual(rerun["state"], "already_synced")

            # open_pr passes ship=False (never auto-/ship high-risk workflow PRs)
            ship_calls: list[dict] = []

            def fake_ship(wt, **kw):
                ship_calls.append(kw)
                return {"pr_number": 7, "pr_url": "https://github.com/example-owner/svc/pull/7"}

            with patch("dev_infra.fleet_sync.ship_pr.ship_pr", side_effect=fake_ship):
                pr_res = fleet_sync.sync_repo(
                    repo,
                    apply=True,
                    open_pr=True,
                    offline=True,
                    host_defaults_path=defaults_file,
                )
            self.assertEqual(pr_res["pr_number"], 7)
            self.assertEqual(len(ship_calls), 1)
            self.assertFalse(ship_calls[0]["ship"])

            # Labels sync calls gh label create --force for all STANDARD_LABELS
            gh_calls: list[list[str]] = []

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                gh_calls.append(cmd_list)
                return _ok("", cmd_list)

            label_res = fleet_sync.sync_repo(
                repo,
                apply=False,
                sync_labels=True,
                offline=True,
                host_defaults_path=defaults_file,
                gh_bin="gh",
                runner=fake_runner,
            )
            self.assertEqual(label_res["labels"]["state"], "ok")
            self.assertEqual(len(gh_calls), len(init_project.STANDARD_LABELS))
            self.assertTrue(all(c[1:3] == ["label", "create"] and "--force" in c for c in gh_calls))

            # Dirty existing worktree returns worktree_dirty without clobbering
            (wt_path / "UNCOMMITTED.txt").write_text("dirty\n", encoding="utf-8")
            dirty_res = fleet_sync.sync_repo(
                repo,
                apply=True,
                offline=True,
                host_defaults_path=defaults_file,
            )
            self.assertEqual(dirty_res["state"], "worktree_dirty")
            self.assertTrue((wt_path / "UNCOMMITTED.txt").is_file())


if __name__ == "__main__":
    unittest.main()
