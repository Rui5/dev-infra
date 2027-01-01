"""Lightweight synthetic smoke check runner for CLIs, daemons, and MCP servers."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any, Callable, Optional, Sequence

from dev_infra import auto_heal
from dev_infra.config import load_project_config
from dev_infra.watchdog import probe_health_url, resolve_health_ca_file


def run_smoke(
    repo: Path,
    *,
    timeout: int = 120,
    command_only: bool = False,
    prober: Optional[Callable[[str, float], tuple[bool, str]]] = None,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> dict[str, Any]:
    """Execute verify.smoke against an ephemeral synthetic data dir (or probe ops.health_url)."""
    cfg = load_project_config(repo)
    start = time.monotonic()

    if cfg.verify.smoke:
        with tempfile.TemporaryDirectory(prefix="devkit-smoke-") as tmp_dir:
            env = auto_heal.hermetic_ci_env()
            env["DEV_INFRA_SMOKE_DATA_DIR"] = str(Path(tmp_dir).resolve())
            src_dir = cfg.repo_root / "src"
            if src_dir.is_dir():
                old_pp = env.get("PYTHONPATH", "")
                env["PYTHONPATH"] = f"{src_dir.resolve()}:{old_pp}" if old_pp else str(src_dir.resolve())
            try:
                proc = runner(
                    list(cfg.verify.smoke),
                    cwd=cfg.repo_root,
                    env=env,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
            except subprocess.TimeoutExpired:
                duration_ms = int((time.monotonic() - start) * 1000)
                return {"ok": False, "mode": "command", "duration_ms": duration_ms, "detail": f"timed out after {timeout}s"}
            duration_ms = int((time.monotonic() - start) * 1000)
            ok = proc.returncode == 0
            detail = "smoke passed" if ok else (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[-400:]
            return {"ok": ok, "mode": "command", "duration_ms": duration_ms, "detail": detail}

    if command_only:
        return {"ok": True, "mode": "unconfigured", "duration_ms": 0, "detail": "no verify.smoke configured (command-only)"}

    if cfg.ops.health_url:
        active_prober = prober or (
            lambda u, t: probe_health_url(u, timeout=t, ca_file=resolve_health_ca_file(cfg))
        )
        ok, detail = active_prober(cfg.ops.health_url, float(min(timeout, cfg.ops.health_timeout_seconds)))
        duration_ms = int((time.monotonic() - start) * 1000)
        return {"ok": ok, "mode": "health_url", "duration_ms": duration_ms, "detail": detail}

    return {"ok": True, "mode": "unconfigured", "duration_ms": 0, "detail": "no verify.smoke or ops.health_url configured"}


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run lightweight smoke verification against synthetic fixtures.")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--command-only", action="store_true", help="Skip ops.health_url probing when verify.smoke is unset")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    result = run_smoke(Path(args.repo).resolve(), timeout=args.timeout, command_only=args.command_only)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        status = "OK" if result["ok"] else "FAIL"
        print(f"smoke ({result['mode']}): {status} - {result['detail']}")
    return 0 if result["ok"] else 1
