"""Tests for ship_pr and land_branch workflows using temporary git repos."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from dev_infra.land_branch import land_branch
from dev_infra.ship_pr import ship_pr


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class ShipAndLandTests(unittest.TestCase):
    def _setup_repo(self, base: Path) -> tuple[Path, Path]:
        repo = base / "app"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        (repo / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": "app",
                    "repo": "example-owner/app",
                    "verify": {"tier0": ["python3", "-c", "print('ok')"], "tier1": ["python3", "-c", "print('ok')"]},
                    "high_risk_paths": ["configs/"],
                }
            ),
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        wt = base / "app-work/feat-x"
        wt.parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "worktree", "add", str(wt), "-b", "feat/x")
        (wt / "hello.txt").write_text("hello synthetic\n", encoding="utf-8")
        _git(wt, "add", "hello.txt")
        _git(wt, "commit", "-m", "feat: add hello")
        return repo.resolve(), wt.resolve()

    def test_ship_pr_dry_run_and_rejects_primary_checkout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._setup_repo(Path(tmp))
            with self.assertRaises(ValueError):
                ship_pr(repo, dry_run=True, no_fetch=True)

            summary = ship_pr(wt, ship=True, dry_run=True, no_fetch=True)
            self.assertEqual(summary["branch"], "feat/x")
            self.assertEqual(summary["ahead"], 1)
            self.assertEqual(summary["changed_files"], ["hello.txt"])
            self.assertEqual(summary["high_risk_files"], [])

    def test_land_branch_fast_forward_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._setup_repo(Path(tmp))
            # Must reject while worktree is still attached
            with self.assertRaises(ValueError):
                land_branch(repo, "feat/x", dry_run=True)

            _git(repo, "worktree", "remove", str(wt))
            preview = land_branch(repo, "feat/x", dry_run=True)
            self.assertTrue(preview["dry_run"])

            landed = land_branch(repo, "feat/x", push=False, verify_tier="1")
            self.assertTrue(landed["deleted_branch"])
            self.assertTrue((repo / "hello.txt").is_file())


if __name__ == "__main__":
    unittest.main()
