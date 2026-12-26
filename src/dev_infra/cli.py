"""Unified `devkit` CLI dispatcher for all shared dev-infra tooling."""

from __future__ import annotations

import sys
from typing import Optional, Sequence

from dev_infra import (
    autofix_worker,
    autopilot,
    backup,
    commit_safety,
    decisions,
    deploy_watcher,
    dispatcher,
    fleet,
    init_project,
    land_branch,
    live_checkout,
    ops_notify,
    reviewer_worker,
    roadmap_sync,
    scout,
    ship_pr,
    smoke,
    watchdog,
)
from dev_infra.hooks import command_guard, main_checkout_guard, proceed, roadmap_sync_hook

_USAGE = """Usage: devkit <command> [args...]

Commands:
  init            Scaffold .dev-infra.json, GitHub caller workflows, and docs
  commit-safety   Scan staged/tracked/worktree/range files for secrets and leaks
  ship-pr         Verify, rebase, push, open/reuse PR, and post /ship from a worktree
  land-branch     Fast-forward land a verified local branch onto default_branch
  roadmap-sync    Two-way split-ownership sync between ROADMAP.md and GitHub Issues
  autofix         Bounded TDD auto-fix & mini-design worker for GitHub Issues
  coder           Specialized Coder worker (issues + PR review revisions)
  reviewer        Read-only adversarial PR Reviewer worker (monotonic ratchet)
  dispatch        Outbound event dispatcher waking coder/reviewer workers
  scout           Idle-time read-only Proactive Scout proposing bounded tasks
  autopilot       Host-wide fleet autopilot (discover, run, status, install)
  decisions       Gemini Decisions API (gemini-decision-2) client & checks
  proceed         Global Hybrid 3-Stage proceed evaluator for agy prompts (status, on, off, eval, prefs, remember, setup-key)
  ops-notify      Host-level sanitized operational alert relay
  deploy-watcher  Pull-only GitOps deploy watcher with detached verify and rollback
  backup          Online SQLite backups, retention pruning, and log rotation
  smoke           Lightweight synthetic smoke checks for CLIs/daemons/MCP
  watchdog        Bounded local service health watchdog
  fleet           Host-level project registry and status dashboard
  live-checkout   Provision independent <project>-live clone and migrate LaunchAgents
  hook            Antigravity hook handlers (main-checkout-guard, command-guard, roadmap-sync, proceed-*)
"""


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(_USAGE.strip())
        return 0

    cmd, rest = args[0], args[1:]
    dispatch = {
        "init": init_project.main,
        "commit-safety": commit_safety.main,
        "ship-pr": ship_pr.main,
        "land-branch": land_branch.main,
        "roadmap-sync": roadmap_sync.main,
        "autofix": autofix_worker.main,
        "coder": autofix_worker.coder_main,
        "reviewer": reviewer_worker.main,
        "dispatch": dispatcher.main,
        "scout": scout.main,
        "autopilot": autopilot.main,
        "decisions": decisions.main,
        "proceed": proceed.main,
        "ops-notify": ops_notify.main,
        "deploy-watcher": deploy_watcher.main,
        "backup": backup.main,
        "smoke": smoke.main,
        "watchdog": watchdog.main,
        "fleet": fleet.main,
        "live-checkout": live_checkout.main,
    }
    if cmd in dispatch:
        return dispatch[cmd](rest)

    if cmd == "hook":
        if not rest or rest[0] in ("-h", "--help"):
            print(
                "Usage: devkit hook "
                "{main-checkout-guard|command-guard|roadmap-sync|proceed-question|proceed-stop|proceed-status}"
            )
            return 0
        hook_name = rest[0]
        if hook_name == "main-checkout-guard":
            return main_checkout_guard.main()
        if hook_name == "command-guard":
            return command_guard.main()
        if hook_name == "roadmap-sync":
            return roadmap_sync_hook.main()
        if hook_name == "proceed-question":
            return proceed.main_ask_question()
        if hook_name == "proceed-stop":
            return proceed.main_stop()
        if hook_name == "proceed-status":
            return proceed.main_status(rest[1:])
        print(f"Unknown hook: {hook_name}", file=sys.stderr)
        return 2

    print(f"Unknown command: {cmd}\n\n{_USAGE.strip()}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
