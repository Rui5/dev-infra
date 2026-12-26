"""Tests for ports registry, Python-first init templates, PRD parsing, and bootstrap."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from dev_infra import init_project, land_branch, ports
from dev_infra.commit_safety import scan_repository
from dev_infra.config import load_project_config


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

                with patch.dict(os.environ):
                    os.environ.pop("PYTHONPATH", None)
                    ok, detail = land_branch.run_verify(proj, load_project_config(proj), tier="0")
                self.assertTrue(ok, msg=f"{tpl} run_verify failed: {detail}")

                if tpl in ("telegram-bot", "mcp-daemon"):
                    self.assertEqual(cfg["ops"]["start_command"], ["python3", "scripts/start.py", "--daemon"])
                    self.assertEqual(cfg["ops"]["stop_command"], ["python3", "scripts/start.py", "--stop"])
                    with socket.socket() as sock:
                        sock.bind(("127.0.0.1", 0))
                        free_port = sock.getsockname()[1]
                    data_dir = root / f"data-{tpl}"
                    env = dict(os.environ)
                    env.pop("PYTHONPATH", None)
                    env["DEV_INFRA_DATA_DIR"] = str(data_dir)
                    env["DEV_INFRA_PORT"] = str(free_port)
                    pid_file = data_dir / f"demo-{tpl}.pid"
                    try:
                        t0 = time.monotonic()
                        start_proc = subprocess.run(
                            cfg["ops"]["start_command"],
                            cwd=proj,
                            env=env,
                            check=False,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        elapsed = time.monotonic() - t0
                        self.assertEqual(start_proc.returncode, 0, msg=f"{tpl} start: {start_proc.stderr}")
                        self.assertLess(elapsed, 5.0, msg=f"{tpl} --daemon took too long: {elapsed:.2f}s")
                        self.assertTrue(pid_file.is_file(), msg=f"{tpl} missing pid file")
                        conn = http.client.HTTPConnection("127.0.0.1", free_port, timeout=2.0)
                        try:
                            conn.request("GET", "/health")
                            resp = conn.getresponse()
                            body = resp.read()
                            self.assertEqual(resp.status, 200)
                            self.assertTrue(json.loads(body.decode("utf-8"))["ok"])
                        finally:
                            conn.close()
                    finally:
                        stop_proc = subprocess.run(
                            cfg["ops"]["stop_command"],
                            cwd=proj,
                            env=env,
                            check=False,
                            capture_output=True,
                            text=True,
                            timeout=10,
                        )
                        self.assertEqual(stop_proc.returncode, 0, msg=f"{tpl} stop: {stop_proc.stderr}")
                        self.assertFalse(pid_file.exists(), msg=f"{tpl} pid file not removed on --stop")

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
            git_env = {
                **os.environ,
                "GIT_AUTHOR_NAME": "Synthetic",
                "GIT_AUTHOR_EMAIL": "dev@example.invalid",
                "GIT_COMMITTER_NAME": "Synthetic",
                "GIT_COMMITTER_EMAIL": "dev@example.invalid",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "GIT_CONFIG_NOSYSTEM": "1",
            }

            def fake_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                if Path(cmd_list[0]).name == "gh":
                    return _ok("", cmd_list)
                return real_run(cmd_list, cwd=cwd, env=git_env, check=check, capture_output=True, text=text)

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
            self.assertTrue(res["github_repo_created"])
            self.assertTrue(res["branch_protected"])
            gh_calls = [c for c in calls if Path(c[0]).name == "gh"]
            repo_create_calls = [c for c in gh_calls if c[1:3] == ["repo", "create"]]
            self.assertEqual(len(repo_create_calls), 1)
            self.assertIn("--push", repo_create_calls[0])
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

    def test_bootstrap_project_reports_gh_failures_and_skips_push_without_head(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            proj = root / "fail-app"
            proj.mkdir()
            calls: list[list[str]] = []
            real_run = subprocess.run
            isolated_git_env = {**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

            def failing_gh_runner(cmd, cwd=None, check=False, capture_output=True, text=True):
                cmd_list = [str(c) for c in cmd]
                calls.append(cmd_list)
                if Path(cmd_list[0]).name == "gh":
                    if cmd_list[1:3] == ["repo", "create"]:
                        return subprocess.CompletedProcess(cmd_list, 1, "", "repo create denied")
                    if cmd_list[1] == "api" and "protection" in " ".join(cmd_list):
                        return subprocess.CompletedProcess(cmd_list, 1, "", "branch main not found")
                    return _ok("", cmd_list)
                if cmd_list[:2] == ["git", "commit"]:
                    return subprocess.CompletedProcess(cmd_list, 128, "", "no user identity")
                return real_run(cmd_list, cwd=cwd, env=isolated_git_env, check=check, capture_output=True, text=text)

            res = init_project.bootstrap_project(
                proj,
                project="fail-app",
                repo_slug="example-owner/fail-app",
                owner="example-owner",
                template="base",
                layout="split",
                ports_path=root / "cfg/ports.json",
                create_dirs=False,
                protect_main=True,
                gh_bin="gh",
                runner=failing_gh_runner,
            )
            self.assertFalse(res["github_repo_created"])
            self.assertIn("repo create denied", res["github_repo_error"])
            self.assertFalse(res["branch_protected"])
            self.assertIn("branch main not found", res["branch_protection_error"])
            repo_create_calls = [c for c in calls if Path(c[0]).name == "gh" and c[1:3] == ["repo", "create"]]
            self.assertEqual(len(repo_create_calls), 1)
            self.assertNotIn("--push", repo_create_calls[0])


if __name__ == "__main__":
    unittest.main()
