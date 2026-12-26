"""Tests for ports registry, Python-first init templates, PRD parsing, and bootstrap."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

from dev_infra import init_project, ports
from dev_infra.commit_safety import scan_repository


def _ok(stdout: str = "", cmd: list[str] | None = None) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(cmd or [], 0, stdout, "")


class InitAndPortsTests(unittest.TestCase):
    def test_port_registry_allocates_idempotently_and_privately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg = Path(tmp).resolve() / "cfg/ports.json"
            p1 = ports.allocate_port("alpha", registry_path=reg, start_port=8200, end_port=8210)
            p1_again = ports.allocate_port("alpha", registry_path=reg, start_port=8200, end_port=8210)
            p2 = ports.allocate_port("beta", registry_path=reg, start_port=8200, end_port=8210)
            self.assertEqual(p1, 8200)
            self.assertEqual(p1_again, 8200)
            self.assertEqual(p2, 8201)
            self.assertEqual(ports.get_port("beta", registry_path=reg), 8201)
            self.assertEqual(ports.list_ports(registry_path=reg), {"alpha": 8200, "beta": 8201})
            self.assertEqual(stat.S_IMODE(reg.stat().st_mode), 0o600)

    def test_python_first_templates_pass_their_own_tests_and_commit_safety(self) -> None:
        for tpl in ("python-cli", "telegram-bot", "mcp-daemon"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                proj = root / f"demo-{tpl}"
                init_project.scaffold_project(
                    proj,
                    project=f"demo-{tpl}",
                    repo_slug=f"example-owner/demo-{tpl}",
                    owner="example-owner",
                    template=tpl,
                    layout="split",
                    port=8311,
                )
                cfg = json.loads((proj / ".dev-infra.json").read_text(encoding="utf-8"))
                self.assertIn(f"/Worktrees/demo-{tpl}", cfg["paths"]["worktree_root"])
                self.assertIn(f"/Services/demo-{tpl}", cfg["paths"]["live_checkout"])
                self.assertIn(f"/Data/demo-{tpl}", cfg["paths"]["data_root"])
                self.assertEqual(cfg["ops"]["manual_reload_paths"], ["AGENTS.md", ".dev-infra.json"])
                self.assertTrue(cfg["verify"]["smoke"])

                subprocess.run(["git", "init", "-b", "main"], cwd=proj, check=True, capture_output=True)
                findings = scan_repository(proj, mode="worktree")
                self.assertEqual(findings, [], msg=f"{tpl}: {findings}")

                env = dict(os.environ)
                env["PYTHONPATH"] = str(proj / "src")
                test_proc = subprocess.run(
                    ["python3", "-m", "unittest", "discover", "-s", "tests"],
                    cwd=proj,
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(test_proc.returncode, 0, msg=f"{tpl} failed:\n{test_proc.stdout}\n{test_proc.stderr}")

    def test_parse_prd_metadata_and_bootstrap_project(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            proj = root / "my-daemon"
            proj.mkdir()
            prd = proj / "docs/PRD.md"
            prd.parent.mkdir(parents=True)
            prd.write_text(
                "---\n"
                "project: my-daemon\n"
                "repo: example-owner/my-daemon\n"
                "template: mcp-daemon\n"
                "owner: example-owner\n"
                "---\n\n"
                "# My Daemon PRD\n",
                encoding="utf-8",
            )
            meta = init_project.parse_prd_metadata(prd)
            self.assertEqual(meta["project"], "my-daemon")
            self.assertEqual(meta["template"], "mcp-daemon")

            calls: list[list[str]] = []
            real_run = subprocess.run

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                if Path(cmd_list[0]).name == "gh":
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, check=check, capture_output=True, text=text)

            res = init_project.bootstrap_project(
                proj,
                project="my-daemon",
                repo_slug="example-owner/my-daemon",
                owner="example-owner",
                template="mcp-daemon",
                layout="split",
                ports_path=root / "cfg/ports.json",
                create_dirs=False,
                protect_main=True,
                gh_bin="gh",
                runner=fake_runner,
            )
            self.assertEqual(res["port"], 8100)
            gh_calls = [c for c in calls if Path(c[0]).name == "gh"]
            self.assertTrue(any(c[1:3] == ["repo", "create"] for c in gh_calls))
            label_calls = [c for c in gh_calls if c[1:3] == ["label", "create"]]
            self.assertEqual(len(label_calls), len(init_project.STANDARD_LABELS))
            self.assertIn("tier:2", [lbl[0] for lbl in init_project.STANDARD_LABELS])
            self.assertIn("tier:3", [lbl[0] for lbl in init_project.STANDARD_LABELS])
            self.assertIn("auto:scout", [lbl[0] for lbl in init_project.STANDARD_LABELS])
            self.assertIn("auto:skip", [lbl[0] for lbl in init_project.STANDARD_LABELS])
            wf_text = (proj / ".github/workflows/pr-auto-merge.yml").read_text(encoding="utf-8")
            self.assertIn("types: [labeled]", wf_text)
            self.assertIn("enable_tier2_auto_ship: true", wf_text)
            scaffold_cfg = json.loads((proj / ".dev-infra.json").read_text(encoding="utf-8"))
            self.assertEqual(scaffold_cfg["decisions"]["model"], "gemini-decision-2")
            self.assertTrue(any(c[1] == "api" and "protection" in " ".join(c) for c in gh_calls))


if __name__ == "__main__":
    unittest.main()
