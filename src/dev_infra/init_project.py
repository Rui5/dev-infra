"""Scaffold .dev-infra.json, Python-first templates, workflows, and one-shot bootstrap."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Callable, Optional, Sequence

from dev_infra import ports
from dev_infra.config import CONFIG_FILENAME, DEFAULT_NEVER_AUTO_SHIP_PATHS
from dev_infra.fs import private_directory
from dev_infra.ship_pr import resolve_gh_bin

STANDARD_LABELS: tuple[tuple[str, str, str], ...] = (
    ("auto:ready", "0e8a16", "Ready for automated coder worker"),
    ("auto:design", "5319e7", "Queued for mini-design proposal"),
    ("auto:in-progress", "fbca04", "Currently claimed by a worker"),
    ("auto:pr-opened", "1d76db", "Draft PR opened by coder worker"),
    ("auto:design-posted", "c5def5", "Design comment posted; awaiting review"),
    ("auto:needs-human", "b60205", "Escalated for owner decision"),
    ("risk:high", "d93f0b", "High-risk change requiring owner gate"),
    ("risk:medium", "fbca04", "Standard risk change"),
    ("risk:low", "0e8a16", "Low-risk change eligible for Tier 3 auto-ship"),
    ("type:feature", "0052cc", "Vertical feature slice"),
    ("review:needed", "1d76db", "Draft PR awaiting read-only reviewer"),
    ("review:changes-requested", "e99695", "Blocking review checklist remains open"),
    ("review:passed", "0e8a16", "Read-only reviewer passed with 0 blocking items"),
    ("tier:1-safe", "5319e7", "Tier 1 PR cleared by multi-layer safety analysis & decision gate"),
    ("tier:2", "fbca04", "Standard feature PR eligible for Tier 2 auto-ship"),
    ("tier:3", "0e8a16", "Low-risk PR eligible for Tier 3 auto-ship"),
    ("auto:scout", "006b75", "Filed proactively by idle-time devkit scout"),
    ("auto:skip", "cfd3d7", "Opt out of automated triage and workers"),
)

TEMPLATES = ("base", "python-cli", "telegram-bot", "mcp-daemon")
LAYOUTS = ("split", "flat")


def _pkg_name(project: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", project.lower()).strip("_")
    return cleaned if cleaned and not cleaned[0].isdigit() else f"pkg_{cleaned or 'app'}"


def _layout_paths(project: str, layout: str) -> dict[str, str]:
    if layout == "flat":
        return {
            "worktree_root": f"~/Projects/{project}-work",
            "worker_checkout": f"~/Projects/{project}-worker",
            "live_checkout": f"~/Projects/{project}-live",
            "data_root": f"~/Projects/{project}-data",
        }
    return {
        "worktree_root": f"~/Worktrees/{project}",
        "worker_checkout": f"~/Worktrees/{project}-worker",
        "live_checkout": f"~/Services/{project}",
        "data_root": f"~/Data/{project}",
    }


def _render_dev_infra_json(
    project: str,
    repo_slug: str,
    owner: str,
    *,
    layout: str = "split",
    template: str = "base",
    port: Optional[int] = None,
) -> str:
    paths = _layout_paths(project, layout)
    smoke_cmd: Optional[list[str]] = None
    health_url: Optional[str] = None
    start_cmd: Optional[list[str]] = None
    stop_cmd: Optional[list[str]] = None
    if template == "python-cli":
        smoke_cmd = ["python3", f"bin/{project}", "--help"]
    elif template == "telegram-bot":
        smoke_cmd = ["python3", "-m", "unittest", "discover", "-s", "tests"]
        if port is not None:
            health_url = f"http://127.0.0.1:{port}/health"
        start_cmd = ["python3", "scripts/start.py", "--daemon"]
        stop_cmd = ["python3", "scripts/start.py", "--stop"]
    elif template == "mcp-daemon":
        smoke_cmd = ["python3", "-m", "unittest", "discover", "-s", "tests"]
        if port is not None:
            health_url = f"http://127.0.0.1:{port}/health"
        start_cmd = ["python3", "scripts/start.py", "--daemon"]
        stop_cmd = ["python3", "scripts/start.py", "--stop"]

    data_marker = project if layout == "split" else f"{project}-data"
    payload = {
        "project": project,
        "repo": repo_slug,
        "allowed_authors": [owner],
        "default_branch": "main",
        "paths": paths,
        "guards": {
            "protect_main_checkout": True,
            "enable_command_guard": True,
            "use_global_plugin": True,
            "allow_worktree_dev_commands": True,
            "allow_for_review_handoff": True,
            "sensitive_path_segments": [data_marker, f"{project}-data", ".ssh", ".gnupg", ".aws", ".env"],
            "extra_allowed_binaries": [],
            "extra_allowed_scripts": [],
        },
        "commit_safety": {
            "max_file_bytes": 524288,
            "allowed_top_level_paths": None,
            "allowed_root_files": None,
            "allowed_binary_paths": [],
            "private_path_markers": [data_marker],
        },
        "verify": {
            "tier0": ["python3", "-m", "unittest", "discover", "-s", "tests"],
            "tier1": ["python3", "-m", "unittest", "discover", "-s", "tests"],
            "tier2": None,
            "eval": None,
            "smoke": smoke_cmd,
        },
        "high_risk_paths": ["AGENTS.md", CONFIG_FILENAME, "configs/"],
        "never_auto_ship_paths": list(DEFAULT_NEVER_AUTO_SHIP_PATHS),
        "roadmap": {
            "path": "docs/ROADMAP.md",
            "marker_prefix": project,
            "section_heading": "## Live GitHub Issue Tracker (Auto-Synced)",
            "transient_labels": ["auto:in-progress"],
        },
        "autofix": {
            "agy_project": f"{project}-worker",
            "test_path_prefixes": ["tests/"],
            "behavioral_paths": [],
            "max_open_auto_prs": 2,
            "max_non_test_loc": 600,
            "max_review_rounds": 5,
            "max_stall_rounds": 2,
            "dispatch_interval_seconds": 45,
            "tier2_auto_ship": True,
            "tier3_auto_ship": True,
            "tier1_safe_auto_ship": True,
            "tier1_waiver_max_non_test_loc": 1500,
            "tier3_max_non_test_loc": 300,
            "design_auto_promote": True,
            "auto_promote_roadmap": True,
            "auto_triage_issues": True,
            "auto_heal_pr_ci": True,
            "auto_merge_fallback": True,
            "scout_enabled": True,
            "scout_interval_hours": 12,
            "scout_max_issues_per_day": 2,
        },
        "ops": {
            "launchd_prefix": f"org.{project}",
            "remote": "origin",
            "poll_interval_seconds": 120,
            "watchdog_interval_seconds": 300,
            "health_url": health_url,
            "start_command": start_cmd,
            "stop_command": stop_cmd,
            "build_command": None,
            "migrate_command": None,
            "pre_deploy_snapshot_dbs": [],
            "backup_retention_count": 14,
            "max_log_bytes": 5242880,
            "auto_file_incidents": True,
            "app_reload_paths": ["src/"],
            "manual_reload_paths": ["AGENTS.md", CONFIG_FILENAME],
            "managed_agents": [f"org.{project}.watchdog", f"org.{project}.deploy"],
        },
        "decisions": {
            "enabled": True,
            "model": "gemini-decision-2",
            "min_confidence": 0.8,
            "risk_threshold": 0.7,
            "enable_triage": True,
            "enable_pre_ship_gate": True,
            "enable_design_fast_path": True,
            "enable_scout_filter": True,
            "scout_min_score": 3.0,
            "enable_tier1_safety_check": True,
            "tier1_min_confidence": 0.9,
            "tier1_min_safety_score": 4.5,
            "tier1_max_hazard_prob": 0.15,
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def _render_start_script(project: str, pkg: str, module: str) -> str:
    proj_lit = json.dumps(project)
    desc_lit = json.dumps(f"Start or stop {project}.")
    return (
        "from __future__ import annotations\n\n"
        "import argparse\n"
        "import http.client\n"
        "import json\n"
        "import os\n"
        "from pathlib import Path\n"
        "import signal\n"
        "import subprocess\n"
        "import sys\n"
        "import tempfile\n"
        "import time\n\n"
        "ROOT = Path(__file__).resolve().parents[1]\n"
        'sys.path.insert(0, str(ROOT / "src"))\n'
        f"from {pkg}.{module} import DEFAULT_PORT, make_health_server\n\n"
        f"PROJECT = {proj_lit}\n\n"
        "def _resolve_pid_file() -> Path:\n"
        '    env_dir = os.environ.get("DEV_INFRA_DATA_DIR", "").strip()\n'
        "    if env_dir:\n"
        '        return Path(env_dir).expanduser() / f"{PROJECT}.pid"\n'
        '    cfg_path = ROOT / ".dev-infra.json"\n'
        "    if cfg_path.is_file():\n"
        "        try:\n"
        '            raw = json.loads(cfg_path.read_text(encoding="utf-8")).get("paths", {}).get("data_root")\n'
        "            if isinstance(raw, str) and raw.strip():\n"
        '                return Path(raw).expanduser() / f"{PROJECT}.pid"\n'
        "        except (OSError, json.JSONDecodeError):\n"
        "            pass\n"
        '    return Path(tempfile.gettempdir()) / f"{PROJECT}.pid"\n\n'
        "def _resolve_port(cli_port: int | None) -> int:\n"
        "    if cli_port is not None:\n"
        "        return cli_port\n"
        '    raw = os.environ.get("DEV_INFRA_PORT") or os.environ.get("PORT")\n'
        "    return int(raw) if raw else DEFAULT_PORT\n\n"
        "def _start_daemon(port: int) -> int:\n"
        "    pid_file = _resolve_pid_file()\n"
        "    try:\n"
        "        pid_file.parent.mkdir(parents=True, exist_ok=True)\n"
        "    except OSError:\n"
        '        pid_file = Path(tempfile.gettempdir()) / f"{PROJECT}.pid"\n'
        "    proc = subprocess.Popen(\n"
        '        [sys.executable, str(Path(__file__).resolve()), "--port", str(port)],\n'
        "        cwd=str(ROOT),\n"
        "        stdin=subprocess.DEVNULL,\n"
        "        stdout=subprocess.DEVNULL,\n"
        "        stderr=subprocess.DEVNULL,\n"
        "        start_new_session=True,\n"
        "    )\n"
        '    pid_file.write_text(f"{proc.pid}\\n", encoding="utf-8")\n'
        "    deadline = time.monotonic() + 3.0\n"
        "    while time.monotonic() < deadline:\n"
        "        if proc.poll() is not None:\n"
        "            pid_file.unlink(missing_ok=True)\n"
        '            print(f"{PROJECT} exited early with code {proc.returncode}", file=sys.stderr)\n'
        "            return 1\n"
        "        try:\n"
        '            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=0.5)\n'
        "            try:\n"
        '                conn.request("GET", "/health")\n'
        "                resp = conn.getresponse()\n"
        "                resp.read()\n"
        "                if resp.status == 200:\n"
        "                    return 0\n"
        "            finally:\n"
        "                conn.close()\n"
        "        except OSError:\n"
        "            pass\n"
        "        time.sleep(0.1)\n"
        "    if proc.poll() is not None:\n"
        "        pid_file.unlink(missing_ok=True)\n"
        '        print(f"{PROJECT} exited early with code {proc.returncode}", file=sys.stderr)\n'
        "        return 1\n"
        "    return 0\n\n"
        "def _stop_daemon() -> int:\n"
        "    pid_file = _resolve_pid_file()\n"
        '    if not pid_file.is_file() and not os.environ.get("DEV_INFRA_DATA_DIR", "").strip():\n'
        '        fallback = Path(tempfile.gettempdir()) / f"{PROJECT}.pid"\n'
        "        if fallback.is_file():\n"
        "            pid_file = fallback\n"
        "    if not pid_file.is_file():\n"
        "        return 0\n"
        "    try:\n"
        '        pid = int(pid_file.read_text(encoding="utf-8").strip())\n'
        "    except (OSError, ValueError):\n"
        "        pid_file.unlink(missing_ok=True)\n"
        "        return 0\n"
        "    try:\n"
        "        os.kill(pid, signal.SIGTERM)\n"
        "    except ProcessLookupError:\n"
        "        pid_file.unlink(missing_ok=True)\n"
        "        return 0\n"
        "    deadline = time.monotonic() + 2.0\n"
        "    while time.monotonic() < deadline:\n"
        "        try:\n"
        "            os.kill(pid, 0)\n"
        "        except ProcessLookupError:\n"
        "            break\n"
        "        time.sleep(0.05)\n"
        "    pid_file.unlink(missing_ok=True)\n"
        "    return 0\n\n"
        "def main() -> int:\n"
        f"    parser = argparse.ArgumentParser(description={desc_lit})\n"
        "    mode = parser.add_mutually_exclusive_group()\n"
        '    mode.add_argument("--daemon", action="store_true")\n'
        '    mode.add_argument("--stop", action="store_true")\n'
        '    parser.add_argument("--port", type=int, default=None)\n'
        "    args = parser.parse_args()\n"
        "    if args.stop:\n"
        "        return _stop_daemon()\n"
        "    port = _resolve_port(args.port)\n"
        "    if args.daemon:\n"
        "        return _start_daemon(port)\n"
        "    server = make_health_server(port=port)\n"
        "    try:\n"
        "        server.serve_forever()\n"
        "    finally:\n"
        "        server.server_close()\n"
        "    return 0\n\n"
        'if __name__ == "__main__":\n'
        "    raise SystemExit(main())\n"
    )


def _template_files(project: str, template: str, port: Optional[int]) -> dict[str, str]:
    if template == "base":
        return {}
    pkg = _pkg_name(project)
    bind_port = port or 8100
    common: dict[str, str] = {
        ".gitignore": "__pycache__/\n*.py[cod]\n.venv/\n*.sqlite3\n*.sqlite3-wal\n*.sqlite3-shm\n.env\n",
        "pyproject.toml": (
            "[build-system]\n"
            'requires = ["setuptools>=61"]\n'
            'build-backend = "setuptools.build_meta"\n\n'
            "[project]\n"
            f'name = "{project}"\n'
            'version = "0.1.0"\n'
            'requires-python = ">=3.9"\n'
            "dependencies = []\n\n"
            "[tool.setuptools.packages.find]\n"
            'where = ["src"]\n'
        ),
        f"src/{pkg}/__init__.py": f'"""Package for {project}."""\n',
    }
    if template == "python-cli":
        common[f"src/{pkg}/cli.py"] = (
            "from __future__ import annotations\n\n"
            "import argparse\n"
            "from typing import Optional, Sequence\n\n"
            "def main(argv: Optional[Sequence[str]] = None) -> int:\n"
            f'    parser = argparse.ArgumentParser(description="{project} CLI")\n'
            '    parser.add_argument("--version", action="store_true")\n'
            "    args = parser.parse_args(argv)\n"
            "    if args.version:\n"
            '        print("0.1.0")\n'
            "        return 0\n"
            f'    print("{project}: ready")\n'
            "    return 0\n"
        )
        common[f"bin/{project}"] = (
            "#!/usr/bin/env python3\n"
            "from pathlib import Path\n"
            "import sys\n"
            'sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))\n'
            f"from {pkg}.cli import main\n"
            "raise SystemExit(main())\n"
        )
        common["tests/test_cli.py"] = (
            "import unittest\n"
            f"from {pkg} import cli\n\n"
            "class CliTests(unittest.TestCase):\n"
            "    def test_main_returns_zero(self) -> None:\n"
            "        self.assertEqual(cli.main([]), 0)\n\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )
        return common

    if template == "telegram-bot":
        common[f"src/{pkg}/bot.py"] = (
            "from __future__ import annotations\n\n"
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            "import json\n\n"
            f"DEFAULT_PORT = {bind_port}\n\n"
            "def handle_command(text: str) -> str:\n"
            '    cleaned = (text or "").strip()\n'
            '    if cleaned == "/health":\n'
            '        return "ok"\n'
            '    return f"echo: {cleaned}"\n\n'
            "class HealthHandler(BaseHTTPRequestHandler):\n"
            "    def do_GET(self) -> None:\n"
            '        if self.path == "/health":\n'
            '            body = json.dumps({"ok": True}).encode("utf-8")\n'
            "            self.send_response(200)\n"
            '            self.send_header("Content-Type", "application/json")\n'
            "            self.end_headers()\n"
            "            self.wfile.write(body)\n"
            "            return\n"
            "        self.send_response(404)\n"
            "        self.end_headers()\n"
            "    def log_message(self, format: str, *args) -> None:\n"
            "        return\n\n"
            "def make_health_server(port: int = DEFAULT_PORT) -> HTTPServer:\n"
            '    return HTTPServer(("127.0.0.1", port), HealthHandler)\n'
        )
        common["scripts/start.py"] = _render_start_script(project, pkg, "bot")
        common["tests/test_bot.py"] = (
            "import unittest\n"
            f"from {pkg} import bot\n\n"
            "class BotTests(unittest.TestCase):\n"
            "    def test_handle_command(self) -> None:\n"
            '        self.assertEqual(bot.handle_command("/health"), "ok")\n'
            '        self.assertEqual(bot.handle_command("hi"), "echo: hi")\n\n'
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )
        return common

    if template == "mcp-daemon":
        common[f"src/{pkg}/server.py"] = (
            "from __future__ import annotations\n\n"
            "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
            "import json\n"
            "from pathlib import Path\n"
            "import sqlite3\n"
            "from typing import Any\n\n"
            f"DEFAULT_PORT = {bind_port}\n\n"
            "def init_db(db_path: Path) -> None:\n"
            "    db_path.parent.mkdir(parents=True, exist_ok=True)\n"
            "    with sqlite3.connect(db_path) as conn:\n"
            '        conn.execute("PRAGMA journal_mode=WAL")\n'
            '        conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, kind TEXT NOT NULL)")\n\n'
            "def handle_rpc(request: dict[str, Any]) -> dict[str, Any]:\n"
            '    method = request.get("method")\n'
            '    req_id = request.get("id")\n'
            '    if method == "initialize":\n'
            f'        return {{"jsonrpc": "2.0", "id": req_id, "result": {{"serverInfo": {{"name": "{project}"}}}}}}\n'
            '    if method == "tools/list":\n'
            '        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "ping"}]}}\n'
            '    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}\n\n'
            "class HealthHandler(BaseHTTPRequestHandler):\n"
            "    def do_GET(self) -> None:\n"
            '        if self.path == "/health":\n'
            '            body = json.dumps({"ok": True}).encode("utf-8")\n'
            "            self.send_response(200)\n"
            '            self.send_header("Content-Type", "application/json")\n'
            "            self.end_headers()\n"
            "            self.wfile.write(body)\n"
            "            return\n"
            "        self.send_response(404)\n"
            "        self.end_headers()\n"
            "    def log_message(self, format: str, *args) -> None:\n"
            "        return\n\n"
            "def make_health_server(port: int = DEFAULT_PORT) -> HTTPServer:\n"
            '    return HTTPServer(("127.0.0.1", port), HealthHandler)\n'
        )
        common["scripts/start.py"] = _render_start_script(project, pkg, "server")
        common["tests/test_server.py"] = (
            "from pathlib import Path\n"
            "import tempfile\n"
            "import unittest\n"
            f"from {pkg} import server\n\n"
            "class ServerTests(unittest.TestCase):\n"
            "    def test_mcp_rpc_and_db_init(self) -> None:\n"
            '        init = server.handle_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})\n'
            '        self.assertIn("result", init)\n'
            '        tools = server.handle_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})\n'
            '        self.assertEqual(tools["result"]["tools"][0]["name"], "ping")\n'
            "        with tempfile.TemporaryDirectory() as tmp:\n"
            '            db = Path(tmp) / "state.sqlite3"\n'
            "            server.init_db(db)\n"
            "            self.assertTrue(db.is_file())\n\n"
            'if __name__ == "__main__":\n'
            "    unittest.main()\n"
        )
        return common
    raise ValueError(f"Unsupported template: {template}")


def parse_prd_metadata(prd_path: Path) -> dict[str, str]:
    """Parse minimal YAML frontmatter (key: value) from docs/PRD.md."""
    text = Path(prd_path).read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    meta: dict[str, str] = {}
    for line in lines[1:]:
        if line.strip() == "---":
            break
        if ":" not in line:
            continue
        key, _, val = line.partition(":")
        clean_k = key.strip().lower()
        clean_v = val.strip().strip("\"'")
        if clean_k and clean_v:
            meta[clean_k] = clean_v
    return meta


PR_TEMPLATE_CONTENT = (
    "## 5-Line Review Packet\n\n"
    "1. **What changed & why:**\n   -\n"
    "2. **Risk tier & security impact:** (`Tier 1 — High Risk` / `Tier 2 — Standard` / `Tier 3 — Low Risk`)\n   -\n"
    "3. **Checks run & exact results:**\n"
    "   - [ ] `devkit commit-safety --staged` (0 findings)\n"
    "   - [ ] Tier 1 verification passed\n"
    "4. **Remaining manual owner gates:**\n   -\n"
    "5. **Rollback procedure:**\n   - `git revert <merge-commit>`\n"
)


def _yaml_single_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def render_managed_workflows(
    *,
    owner: str,
    infra_ref: str = "Rui5/dev-infra@v1",
    default_branch: str = "main",
    verify_command: str = "python3 -m unittest discover -s tests",
    high_risk_paths: Sequence[str] = ("AGENTS.md", CONFIG_FILENAME, "configs/"),
    test_path_prefixes: Sequence[str] = ("tests/",),
    enable_tier1_safe_auto_ship: bool = False,
    enable_tier2_auto_ship: bool = True,
    enable_tier3_auto_ship: bool = True,
    tier1_waiver_max_non_test_loc: int = 1500,
    tier2_max_non_test_loc: int = 600,
    tier3_max_non_test_loc: int = 300,
    never_auto_ship_paths: Sequence[str] = DEFAULT_NEVER_AUTO_SHIP_PATHS,
    with_roadmap_sync: bool = True,
    roadmap_path: str = "docs/ROADMAP.md",
    auto_create_issues: bool = True,
    self_infra_repo: bool = False,
) -> dict[str, str]:
    """Render canonical managed GitHub Actions caller workflows for a project."""
    infra_repo, _, ref = infra_ref.partition("@")
    ref = ref or "main"
    t1_safe_flag = "true" if enable_tier1_safe_auto_ship else "false"
    t2_flag = "true" if enable_tier2_auto_ship else "false"
    t3_flag = "true" if enable_tier3_auto_ship else "false"
    auto_create_flag = "true" if auto_create_issues else "false"
    high_risk_json = json.dumps(list(high_risk_paths), separators=(",", ":"))
    never_auto_ship_json = json.dumps(list(never_auto_ship_paths), separators=(",", ":"))
    test_prefixes_json = json.dumps(list(test_path_prefixes), separators=(",", ":"))

    if self_infra_repo:
        merge_uses = "./.github/workflows/reusable-pr-auto-merge.yml"
        cmds_uses = "./.github/workflows/reusable-pr-commands.yml"
        roadmap_uses = "./.github/workflows/reusable-roadmap-sync.yml"
    else:
        merge_uses = f"{infra_repo}/.github/workflows/reusable-pr-auto-merge.yml@{ref}"
        cmds_uses = f"{infra_repo}/.github/workflows/reusable-pr-commands.yml@{ref}"
        roadmap_uses = f"{infra_repo}/.github/workflows/reusable-roadmap-sync.yml@{ref}"

    merge_with_lines = [
        f"      allowed_actor: {owner}",
    ]
    if default_branch != "main":
        merge_with_lines.append(f"      base_branch: {default_branch}")
    merge_with_lines.append("      required_check: tier0-ci")
    if with_roadmap_sync:
        merge_with_lines.append("      roadmap_workflow: sync-roadmap-issues.yml")
    if self_infra_repo:
        merge_with_lines.append("      post_merge_workflow: float-v1-tag.yml")
    merge_with_lines.extend(
        [
            f"      enable_tier1_safe_auto_ship: {t1_safe_flag}",
            f"      enable_tier2_auto_ship: {t2_flag}",
            f"      enable_tier3_auto_ship: {t3_flag}",
            f"      tier1_waiver_max_non_test_loc: {int(tier1_waiver_max_non_test_loc)}",
            f"      tier2_max_non_test_loc: {int(tier2_max_non_test_loc)}",
            f"      tier3_max_non_test_loc: {int(tier3_max_non_test_loc)}",
            f"      high_risk_paths_json: {_yaml_single_quote(high_risk_json)}",
            f"      never_auto_ship_paths_json: {_yaml_single_quote(never_auto_ship_json)}",
            f"      test_path_prefixes_json: {_yaml_single_quote(test_prefixes_json)}",
        ]
    )

    workflows: dict[str, str] = {}
    if not self_infra_repo:
        workflows[".github/workflows/tier0-ci.yml"] = (
            "name: Tier 0 CI\n\n"
            "on:\n"
            "  pull_request:\n"
            f"    branches: [{default_branch}]\n"
            "  push:\n"
            f"    branches: [{default_branch}]\n\n"
            "permissions:\n  contents: read\n\n"
            "jobs:\n"
            "  tier0-ci:\n"
            f"    uses: {infra_repo}/.github/workflows/reusable-tier0-ci.yml@{ref}\n"
            "    with:\n"
            f"      infra_ref: {ref}\n"
            f"      verify_command: {json.dumps(verify_command)}\n"
        )

    workflows[".github/workflows/pr-auto-merge.yml"] = (
        "name: Owner PR Auto-Merge\n\n"
        "on:\n"
        "  pull_request_review:\n    types: [submitted]\n"
        "  pull_request:\n    types: [labeled]\n"
        "  issue_comment:\n    types: [created]\n\n"
        "permissions:\n"
        "  contents: write\n"
        "  pull-requests: write\n"
        "  checks: read\n"
        "  issues: write\n"
        "  actions: write\n\n"
        "concurrency:\n"
        "  group: ${{ github.repository }}-main-merge\n"
        "  cancel-in-progress: false\n\n"
        "jobs:\n"
        "  auto-merge:\n"
        f"    uses: {merge_uses}\n"
        "    with:\n"
        + "\n".join(merge_with_lines)
        + "\n"
    )

    workflows[".github/workflows/pr-commands.yml"] = (
        "name: PR and Issue Owner Commands\n\n"
        "on:\n"
        "  issue_comment:\n    types: [created]\n\n"
        "permissions:\n"
        "  issues: write\n"
        "  pull-requests: write\n\n"
        "jobs:\n"
        "  commands:\n"
        f"    uses: {cmds_uses}\n"
        "    with:\n"
        f"      allowed_actor: {owner}\n"
    )

    if with_roadmap_sync:
        roadmap_with_lines = []
        if not self_infra_repo:
            roadmap_with_lines.append(f"      infra_ref: {ref}")
        roadmap_with_lines.extend(
            [
                f"      allowed_actor: {owner}",
                "      mode: ${{ inputs.mode || 'both' }}",
                f"      auto_create_issues: {auto_create_flag}",
            ]
        )
        workflows[".github/workflows/sync-roadmap-issues.yml"] = (
            "name: Sync Roadmap and GitHub Issues\n\n"
            "on:\n"
            "  push:\n"
            f"    branches: [{default_branch}]\n"
            f"    paths: [{roadmap_path}]\n"
            "  issues:\n"
            "    types: [opened, edited, closed, reopened, labeled, unlabeled]\n"
            "  workflow_dispatch:\n"
            "    inputs:\n      mode:\n        type: choice\n        default: both\n        options: [both, roadmap-to-issues, issues-to-roadmap]\n\n"
            "permissions:\n  contents: write\n  issues: write\n\n"
            "concurrency:\n"
            "  group: ${{ github.repository }}-roadmap-sync\n"
            "  cancel-in-progress: false\n\n"
            "jobs:\n"
            "  sync:\n"
            f"    uses: {roadmap_uses}\n"
            "    with:\n"
            + "\n".join(roadmap_with_lines)
            + "\n"
        )
    return workflows


def scaffold_project(
    target_dir: Path,
    *,
    project: str,
    repo_slug: str,
    owner: str = "Rui5",
    infra_ref: str = "Rui5/dev-infra@v1",
    template: str = "base",
    layout: str = "split",
    port: Optional[int] = None,
    with_roadmap_sync: bool = True,
    with_local_plugin: bool = False,
    overwrite: bool = False,
) -> list[Path]:
    """Write starter config, caller GitHub workflows, PR template, docs, and template source."""
    if template not in TEMPLATES:
        raise ValueError(f"Unsupported template: {template} (expected one of {TEMPLATES})")
    if layout not in LAYOUTS:
        raise ValueError(f"Unsupported layout: {layout} (expected one of {LAYOUTS})")

    root = Path(target_dir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)

    files: dict[str, str] = {
        CONFIG_FILENAME: _render_dev_infra_json(project, repo_slug, owner, layout=layout, template=template, port=port),
        ".github/PULL_REQUEST_TEMPLATE.md": PR_TEMPLATE_CONTENT,
        "docs/ROADMAP.md": (
            f"# {project} Roadmap\n\n"
            "## Active Milestones\n\n"
            "## Live GitHub Issue Tracker (Auto-Synced)\n\n"
            f"<!-- {project}-issues-sync:start -->\n"
            "| Issue | State | Labels | Title |\n"
            "| --- | --- | --- | --- |\n"
            f"<!-- {project}-issues-sync:end -->\n"
        ),
        "docs/DECISIONS.md": f"# {project} Architecture Decision Log\n\nRecord dated architectural decisions here.\n",
    }
    files.update(
        render_managed_workflows(
            owner=owner,
            infra_ref=infra_ref,
            enable_tier1_safe_auto_ship=True,
            with_roadmap_sync=with_roadmap_sync,
        )
    )

    if with_local_plugin:
        files[".agents/plugins.json"] = (
            json.dumps({"entries": [{"path": "~/Projects/dev-infra/plugins"}]}, indent=2) + "\n"
        )

    files.update(_template_files(project, template, port))

    written: list[Path] = []
    for rel, content in files.items():
        dest = root / rel
        if dest.exists() and not overwrite:
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        if rel.startswith("bin/"):
            os.chmod(dest, 0o755)
        written.append(dest)
    return written


def bootstrap_project(
    target_dir: Path,
    *,
    project: str,
    repo_slug: str,
    owner: str = "Rui5",
    infra_ref: str = "Rui5/dev-infra@v1",
    template: str = "base",
    layout: str = "split",
    ports_path: Optional[Path] = None,
    projects_registry_path: Optional[Path] = None,
    create_dirs: bool = True,
    create_github_repo: bool = True,
    seed_labels: bool = True,
    protect_main: bool = False,
    dry_run: bool = False,
    gh_bin: Optional[str] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """One-shot Day-0 bootstrap: port allocation, scaffold, dirs, git init, GitHub repo, labels, protection."""
    root = Path(target_dir).expanduser().resolve()
    allocated_port: Optional[int] = None
    if template in ("telegram-bot", "mcp-daemon"):
        allocated_port = 8100 if dry_run else ports.allocate_port(project, registry_path=ports_path)

    layout_dirs = _layout_paths(project, layout)
    summary: dict[str, Any] = {
        "project": project,
        "repo": repo_slug,
        "template": template,
        "layout": layout,
        "port": allocated_port,
        "dry_run": dry_run,
        "paths": layout_dirs,
    }
    if dry_run:
        summary["labels"] = [lbl[0] for lbl in STANDARD_LABELS]
        return summary

    written = scaffold_project(
        root,
        project=project,
        repo_slug=repo_slug,
        owner=owner,
        infra_ref=infra_ref,
        template=template,
        layout=layout,
        port=allocated_port,
    )
    summary["written_count"] = len(written)

    if create_dirs:
        Path(layout_dirs["worktree_root"]).expanduser().mkdir(parents=True, exist_ok=True)
        private_directory(Path(layout_dirs["data_root"]).expanduser(), repo_root=root)

    if projects_registry_path is not None or create_dirs:
        from dev_infra import fleet

        fleet.register_project(root, registry_path=projects_registry_path)

    if not (root / ".git").exists():
        runner(["git", "init", "-b", "main"], cwd=root, check=True, capture_output=True, text=True)
        runner(["git", "add", "."], cwd=root, check=True, capture_output=True, text=True)
        runner(["git", "commit", "-m", f"chore: bootstrap {project} ({template})"], cwd=root, check=False, capture_output=True, text=True)

    gh = resolve_gh_bin(gh_bin) if (create_github_repo or seed_labels or protect_main) else ""
    if create_github_repo:
        repo_cmd = [gh, "repo", "create", repo_slug, "--private", "--source", str(root), "--remote", "origin"]
        if (root / ".git").exists():
            head_proc = runner(
                ["git", "rev-parse", "--verify", "HEAD"],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
            if head_proc.returncode == 0:
                repo_cmd.append("--push")
        repo_proc = runner(
            repo_cmd,
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        summary["github_repo_created"] = repo_proc.returncode == 0
        if repo_proc.returncode != 0:
            detail = (repo_proc.stderr or repo_proc.stdout or f"exit {repo_proc.returncode}").strip()
            summary["github_repo_error"] = detail[-400:]

    if seed_labels:
        for name, color, desc in STANDARD_LABELS:
            runner(
                [gh, "label", "create", name, "--repo", repo_slug, "--color", color, "--description", desc, "--force"],
                cwd=root,
                check=False,
                capture_output=True,
                text=True,
            )
        summary["labels_seeded"] = len(STANDARD_LABELS)

    if protect_main:
        prot_proc = runner(
            [
                gh,
                "api",
                "-X",
                "PUT",
                f"repos/{repo_slug}/branches/main/protection",
                "-H",
                "Accept: application/vnd.github+json",
                "-f",
                "required_status_checks[strict]=true",
                "-f",
                "required_status_checks[contexts][]=tier0-ci",
            ],
            cwd=root,
            check=False,
            capture_output=True,
            text=True,
        )
        summary["branch_protected"] = prot_proc.returncode == 0
        if prot_proc.returncode != 0:
            detail = (prot_proc.stderr or prot_proc.stdout or f"exit {prot_proc.returncode}").strip()
            summary["branch_protection_error"] = detail[-400:]

    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Initialize or bootstrap a project with dev-infra.")
    parser.add_argument("target", nargs="?", default=".", help="Target project directory (default: cwd)")
    parser.add_argument("--project", default=None, help="Short lowercase project slug")
    parser.add_argument("--repo", default=None, help="GitHub owner/repo slug")
    parser.add_argument("--owner", default=None, help="GitHub owner username")
    parser.add_argument("--infra-ref", default="Rui5/dev-infra@v1", help="Reusable workflow ref")
    parser.add_argument("--template", choices=TEMPLATES, default=None)
    parser.add_argument("--layout", choices=LAYOUTS, default="split")
    parser.add_argument("--from-prd", default=None, help="Read project/repo/template/owner metadata from PRD frontmatter")
    parser.add_argument("--bootstrap", action="store_true", help="Provision port, dirs, git repo, GitHub repo, and labels")
    parser.add_argument("--protect-main", action="store_true", help="Configure branch protection requiring tier0-ci")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-roadmap-sync", action="store_true")
    parser.add_argument("--with-local-plugin", action="store_true")
    parser.add_argument("--overwrite", action="store_true")
    args = parser.parse_args(argv)

    meta = parse_prd_metadata(Path(args.from_prd)) if args.from_prd else {}
    project = args.project or meta.get("project")
    repo_slug = args.repo or meta.get("repo")
    owner = args.owner or meta.get("owner") or "Rui5"
    template = args.template or meta.get("template") or meta.get("stack") or "base"
    if not project or not repo_slug:
        parser.error("--project and --repo are required (or supply via --from-prd frontmatter)")

    if args.bootstrap:
        res = bootstrap_project(
            Path(args.target),
            project=project,
            repo_slug=repo_slug,
            owner=owner,
            infra_ref=args.infra_ref,
            template=template,
            layout=args.layout,
            protect_main=args.protect_main,
            dry_run=args.dry_run,
        )
        print(json.dumps(res, indent=2))
        return 0

    written = scaffold_project(
        Path(args.target),
        project=project,
        repo_slug=repo_slug,
        owner=owner,
        infra_ref=args.infra_ref,
        template=template,
        layout=args.layout,
        with_roadmap_sync=not args.no_roadmap_sync,
        with_local_plugin=args.with_local_plugin,
        overwrite=args.overwrite,
    )
    print(json.dumps({"written": [str(p) for p in written]}, indent=2))
    return 0
