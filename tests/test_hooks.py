"""Tests for Antigravity hooks (main-checkout-guard, command-guard, roadmap-sync)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from dev_infra.config import load_project_config
from dev_infra.hooks import command_guard, main_checkout_guard, roadmap_sync_hook


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


class HooksTests(unittest.TestCase):
    def _make_repo_with_worktree(self, base: Path) -> tuple[Path, Path]:
        repo = base / "proj"
        repo.mkdir()
        _git(repo, "init", "-b", "main")
        _git(repo, "config", "user.name", "Synthetic")
        _git(repo, "config", "user.email", "dev@example.invalid")
        (repo / ".dev-infra.json").write_text(
            json.dumps(
                {
                    "project": "proj",
                    "guards": {"protect_main_checkout": True, "sensitive_path_segments": ["proj-data", ".ssh"]},
                    "roadmap": {"path": "docs/ROADMAP.md", "marker_prefix": "proj"},
                }
            ),
            encoding="utf-8",
        )
        (repo / "docs").mkdir()
        (repo / "docs/ROADMAP.md").write_text(
            "# Roadmap\n\n## Backlog\n\n<!-- proj-issues-sync:start -->\n<!-- proj-issues-sync:end -->\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "init")
        wt = base / "proj-work/feat-a"
        wt.parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "worktree", "add", str(wt), "-b", "feat/a")
        return repo.resolve(), wt.resolve()

    def test_main_checkout_guard_blocks_primary_and_allows_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, wt = self._make_repo_with_worktree(Path(tmp))

            # Direct edit in primary checkout -> deny
            res_primary = main_checkout_guard.evaluate_hook(
                {
                    "cwd": str(repo),
                    "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "README.md")}},
                }
            )
            self.assertEqual(res_primary["decision"], "deny")

            # Edit inside linked worktree -> allow
            res_wt = main_checkout_guard.evaluate_hook(
                {
                    "cwd": str(wt),
                    "toolCall": {"name": "edit_file", "args": {"Path": str(wt / "README.md")}},
                }
            )
            self.assertEqual(res_wt["decision"], "allow")

            # Mutating git command targeting primary -> deny
            res_git = main_checkout_guard.evaluate_hook(
                {
                    "cwd": str(wt),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": f"git -C {repo} commit -m nope"}},
                }
            )
            self.assertEqual(res_git["decision"], "deny")

            # Read-only git command in primary -> allow
            res_status = main_checkout_guard.evaluate_hook(
                {
                    "cwd": str(repo),
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "git status --short"}},
                }
            )
            self.assertEqual(res_status["decision"], "allow")

    def test_global_plugin_defers_to_repo_with_own_evermind_hooks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "legacy"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            (repo / ".agents").mkdir()
            (repo / ".agents/hooks.json").write_text(
                json.dumps({"evermind-main-checkout-guard": {"enabled": True}, "evermind-low-risk-command-guard": {"enabled": True}}),
                encoding="utf-8",
            )
            res = main_checkout_guard.evaluate_hook(
                {"cwd": str(repo), "toolCall": {"name": "edit_file", "args": {"Path": str(repo / "x.py")}}}
            )
            self.assertEqual(res["decision"], "allow")

    def test_command_guard_allowlist_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _ = self._make_repo_with_worktree(Path(tmp))
            cfg = load_project_config(repo)

            self.assertTrue(command_guard.is_low_risk_command("git status --short", cfg=cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("python3 -m unittest discover -s tests", cfg=cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit commit-safety --staged", cfg=cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit ship-pr --dry-run", cfg=cfg)[0])

            # Fail closed on pipes, sensitive paths, mutating commands
            self.assertFalse(command_guard.is_low_risk_command("git status | cat", cfg=cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("cat ../proj-data/secret.json", cfg=cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("git push origin main", cfg=cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("rm -rf /tmp/x", cfg=cfg)[0])

            # Quote-aware git grep regexes allowed; substitution and dangerous flags rejected
            for allowed_grep in (
                'git grep -E "foo|bar"',
                "git grep -n 'a|b' -- src/",
            ):
                self.assertTrue(command_guard.is_low_risk_command(allowed_grep, cfg=cfg, in_worktree=False)[0], msg=allowed_grep)
                self.assertTrue(command_guard.is_low_risk_command(allowed_grep, cfg=cfg, in_worktree=True)[0], msg=allowed_grep)
            for bad_grep in (
                'git grep "$(id)"',
                'git grep "`id`"',
                "git grep -O foo",
                "git grep --open-files-in-pager=less foo",
                "git grep --no-index foo",
                "git grep --file=/etc/hosts",
                "git grep -f /etc/hosts",
            ):
                self.assertFalse(command_guard.is_low_risk_command(bad_grep, cfg=cfg, in_worktree=True)[0], msg=bad_grep)

            # Env prefix PYTHONPATH=src allowed; git worktree add inside worktree_root allowed
            self.assertTrue(
                command_guard.is_low_risk_command("PYTHONPATH=src python3 -m unittest discover -s tests", cfg=cfg)[0]
            )
            wt_cfg = load_project_config(repo)
            target_wt = wt_cfg.paths.worktree_root / "new-slice"
            self.assertTrue(
                command_guard.is_low_risk_command(f"git worktree add {target_wt} -b feat/new-slice main", cfg=wt_cfg, cwd=repo)[0]
            )
            self.assertFalse(
                command_guard.is_low_risk_command(f"git worktree add {repo}/bad -b feat/bad main", cfg=wt_cfg, cwd=repo)[0]
            )

            # Chained git add && git commit allowed ONLY inside linked worktree
            chain = "git add -A && git commit -m feat"
            self.assertFalse(command_guard.is_low_risk_command(chain, cfg=wt_cfg, in_worktree=False)[0])
            self.assertTrue(command_guard.is_low_risk_command(chain, cfg=wt_cfg, in_worktree=True)[0])
            # git push, sensitive paths, and pipes still fail closed even inside worktree
            self.assertFalse(command_guard.is_low_risk_command("git push origin feat/x", cfg=wt_cfg, in_worktree=True)[0])
            self.assertFalse(command_guard.is_low_risk_command("git add . && git status | cat", cfg=wt_cfg, in_worktree=True)[0])
            self.assertFalse(command_guard.is_low_risk_command("cat ../proj-data/secret.json && git status", cfg=wt_cfg, in_worktree=True)[0])

            # devkit decisions read-only/dry-run allowed; live API call asks
            self.assertTrue(command_guard.is_low_risk_command("devkit decisions status", cfg=wt_cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit decisions check --dry-run --text hi", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit decisions check --text hi", cfg=wt_cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit decisions tier1-check --dry-run", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit decisions tier1-check", cfg=wt_cfg)[0])

            # devkit fleet read-only allowed; mutating flags/subcommands ask
            self.assertTrue(command_guard.is_low_risk_command("devkit fleet sync", cfg=wt_cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit fleet sync --dry-run --offline", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet sync --apply", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet sync --open-pr", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet sync --sync-labels", cfg=wt_cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit fleet defaults show", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet defaults init", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet defaults init --overwrite", cfg=wt_cfg)[0])
            self.assertTrue(command_guard.is_low_risk_command("devkit fleet discover", cfg=wt_cfg)[0])
            self.assertFalse(command_guard.is_low_risk_command("devkit fleet discover --register", cfg=wt_cfg)[0])

            # devkit ship-pr --for-review allowed only in worktree when allow_for_review_handoff=True
            handoff_repo = Path(tmp) / "handoff"
            handoff_repo.mkdir()
            _git(handoff_repo, "init", "-b", "main")
            _git(handoff_repo, "config", "user.name", "Synthetic")
            _git(handoff_repo, "config", "user.email", "dev@example.invalid")
            (handoff_repo / ".dev-infra.json").write_text(
                json.dumps({"project": "handoff", "guards": {"allow_for_review_handoff": True}}),
                encoding="utf-8",
            )
            handoff_cfg = load_project_config(handoff_repo, use_host_defaults=False)
            self.assertTrue(command_guard.is_low_risk_command("devkit ship-pr --for-review", cfg=handoff_cfg, in_worktree=True)[0])
            self.assertTrue(
                command_guard.is_low_risk_command(
                    "devkit ship-pr --for-review --verify-tier 1 --title 'feat: slice'",
                    cfg=handoff_cfg,
                    in_worktree=True,
                )[0]
            )
            self.assertFalse(command_guard.is_low_risk_command("devkit ship-pr --for-review", cfg=handoff_cfg, in_worktree=False)[0])
            for bad_cmd in (
                "devkit ship-pr",
                "devkit ship-pr --ship",
                "devkit ship-pr --for-review --ship",
                "devkit ship-pr --for-review --cleanup-worktree",
                "devkit ship-pr --for-review --remote upstream",
                "devkit ship-pr --for-review --verify-tier none",
            ):
                self.assertFalse(command_guard.is_low_risk_command(bad_cmd, cfg=handoff_cfg, in_worktree=True)[0], msg=bad_cmd)

            off_cfg = load_project_config(repo, use_host_defaults=False)
            self.assertFalse(command_guard.is_low_risk_command("devkit ship-pr --for-review", cfg=off_cfg, in_worktree=True)[0])

            # From primary checkout: allow --for-review --worktree <valid linked worktree>, deny bad targets
            wt_root = Path(tmp) / "handoff-work"
            wt_ok = wt_root / "slice-ok"
            wt_root.mkdir(parents=True, exist_ok=True)
            (handoff_repo / ".dev-infra.json").write_text(
                json.dumps(
                    {
                        "project": "handoff",
                        "paths": {"worktree_root": str(wt_root)},
                        "guards": {"allow_for_review_handoff": True},
                    }
                ),
                encoding="utf-8",
            )
            _git(handoff_repo, "add", ".dev-infra.json")
            _git(handoff_repo, "commit", "-m", "init handoff")
            _git(handoff_repo, "worktree", "add", str(wt_ok), "-b", "feat/slice-ok")
            handoff_cfg2 = load_project_config(handoff_repo, use_host_defaults=False)
            self.assertTrue(
                command_guard.is_low_risk_command(
                    f"devkit ship-pr --for-review --worktree {wt_ok}",
                    cfg=handoff_cfg2,
                    in_worktree=False,
                    cwd=handoff_repo,
                )[0]
            )
            self.assertTrue(
                command_guard.is_low_risk_command(
                    f"devkit ship-pr --for-review --worktree={wt_ok}",
                    cfg=handoff_cfg2,
                    in_worktree=False,
                    cwd=handoff_repo,
                )[0]
            )
            outside_dir = Path(tmp) / "outside"
            outside_dir.mkdir()
            for bad_primary_cmd in (
                "devkit ship-pr --for-review",
                f"devkit ship-pr --for-review --worktree {handoff_repo}",
                f"devkit ship-pr --for-review --worktree {outside_dir}",
                f"devkit ship-pr --for-review --ship --worktree {wt_ok}",
                f"devkit ship-pr --ship --worktree {wt_ok}",
            ):
                self.assertFalse(
                    command_guard.is_low_risk_command(
                        bad_primary_cmd,
                        cfg=handoff_cfg2,
                        in_worktree=False,
                        cwd=handoff_repo,
                    )[0],
                    msg=bad_primary_cmd,
                )

    def test_roadmap_stop_hook_blocks_newly_added_unlinked_item(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, wt = self._make_repo_with_worktree(Path(tmp))
            rm = wt / "docs/ROADMAP.md"
            rm.write_text(
                "# Roadmap\n\n## Backlog\n\n1. **Unlinked Task**: missing issue link\n\n"
                "<!-- proj-issues-sync:start -->\n<!-- proj-issues-sync:end -->\n",
                encoding="utf-8",
            )
            out = roadmap_sync_hook.evaluate_stop_hook({"cwd": str(wt), "terminationReason": "NO_TOOL_CALL"})
            self.assertEqual(out.get("decision"), "block")

            # Link the item -> hook passes silently
            rm.write_text(
                "# Roadmap\n\n## Backlog\n\n1. **Linked Task**: tracked in [#7](https://github.com/example/proj/issues/7)\n\n"
                "<!-- proj-issues-sync:start -->\n<!-- proj-issues-sync:end -->\n",
                encoding="utf-8",
            )
            out_ok = roadmap_sync_hook.evaluate_stop_hook({"cwd": str(wt), "terminationReason": "NO_TOOL_CALL"})
            self.assertEqual(out_ok, {})


if __name__ == "__main__":
    unittest.main()
