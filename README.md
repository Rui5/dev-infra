# dev-infra

Shared Antigravity guardrails, GitHub PR/issue automation, and Mac mini self-hosted ops tooling extracted into a zero-dependency Python 3.9+ package (`devkit`), native Antigravity plugin (`plugins/devkit-infra/`), and reusable GitHub Actions workflows (`.github/workflows/`).

## Quick Start on This Mac

### 1. Run `devkit` directly (zero dependencies, works inside macOS Terminal Sandbox & LaunchAgents)

```sh
~/Projects/dev-infra/bin/devkit --help
```

Optionally expose `devkit` on your interactive shell `PATH`:

```sh
mkdir -p ~/.local/bin
ln -sf ~/Projects/dev-infra/bin/devkit ~/.local/bin/devkit
```

*(Or install editable into a virtualenv / `pipx` / `uv tool` via `pyproject.toml`.)*

### 2. Enable the Antigravity Plugin

**Option A — Global (all future repos on this Mac):** add `~/.gemini/config/plugins.json`:

```json
{
  "entries": [
    { "path": "~/Projects/dev-infra/plugins" }
  ]
}
```

**Option B — Per-project opt-in:** pass `--with-local-plugin` to `devkit init` (writes `<project>/.agents/plugins.json`).

> **Evermind compatibility:** Repos that already define their own repo-local `.agents/hooks.json` guards without `.dev-infra.json` (like `~/Projects/evermind`) are automatically skipped by the global plugin hooks so there is zero collision.

### 3. Bootstrap a New Project

```sh
~/Projects/dev-infra/bin/devkit init ~/Projects/my-app \
  --project my-app \
  --repo Rui5/my-app \
  --owner Rui5
```

This creates:
- `.dev-infra.json` (the single declarative config read by all hooks and CLI commands)
- `.github/PULL_REQUEST_TEMPLATE.md`
- `.github/workflows/{tier0-ci,pr-auto-merge,sync-roadmap-issues}.yml` calling `Rui5/dev-infra@v1`
- `docs/{ROADMAP,DECISIONS}.md`

### 4. Host-Level Shared Alert Relay (Optional, for Mac Mini Hosted Apps)

Create `~/.config/dev-infra/ops-notify.json` with `0600` permissions:

```json
{
  "enabled": true,
  "channel": "telegram",
  "command": "/Users/<you>/.local/bin/notify-relay.sh",
  "timeout_seconds": 8
}
```

All `autofix`, `deploy-watcher`, and `watchdog` alerts across all projects flow through this single relay, prefixed with `[<project>:<source>]`.

## CLI Commands

| Command | Purpose |
| --- | --- |
| `devkit init` | Scaffold `.dev-infra.json`, Python-first templates (`mcp-daemon`, `telegram-bot`, `python-cli`, `base`), caller workflows, and `--bootstrap` (`--from-prd`) |
| `devkit commit-safety` | Scan `--staged`, `--tracked`, `--worktree`, `--paths`, or `--range` for secrets/emails/binaries/paths (dynamic `paths.data_root` protection; `--install-hook` for pre-commit) |
| `devkit ship-pr` | Verify, auto-rebase, push, open/reuse PR, hand off Draft PR via `--for-review` (`review:needed`, no `/ship`), or post `/ship` and clean up linked worktree |
| `devkit land-branch` | Local fast-forward merge with range commit-safety, verification, rollback, and optional `--push` |
| `devkit roadmap-sync` | Two-way split-ownership sync between `docs/ROADMAP.md` and GitHub Issues (`roadmap-to-issues`, `issues-to-roadmap`, `create-issues`, `check`) |
| `devkit autofix` | Legacy bounded TDD auto-fix & mini-design worker (`status`, `run`, `reset`, `install`) |
| `devkit coder` | Specialized Coder worker (issues + `type:feature` slices + PR review revisions with label transitions and `max_fix_retries`) |
| `devkit reviewer` | Read-only adversarial PR Reviewer worker (distinct flagship model, Checklist Locking, closed `blocking` enum, `max_review_rounds = 5`, stall/oscillation early-stop) |
| `devkit dispatch` | Outbound 30–60s event dispatcher waking `auto_merge`, `reviewer`, `self_heal` (`rebase`/`ci_fix`), `revision`, `coder`, roadmap promotion, auto-triage, and idle `scout` (`status`, `run`, `install`) |
| `devkit scout` | Idle-time read-only Proactive Scout proposing daily-capped bounded next tasks from PRD/ROADMAP/DECISIONS (`status`, `run`, `reset`) |
| `devkit autopilot` | Host-wide fleet autopilot coordinating `dispatch`, `deploy-watcher`, and `watchdog` across registered repos (`discover`, `run`, `status`, `install`, `uninstall`) |
| `devkit decisions` | Zero-dependency Gemini Decisions API (`gemini-decision-2`) client for semantic issue triage, monotonic Tier-1 pre-ship safety gate, design fast-path, Scout filtering, and Tier 1 safety waiver check (`status`, `check`, `tier1-check`; uses `GEMINI_API_KEY` or `0600` `~/.config/dev-infra/gemini-decisions.json`, falling back/failing closed when unconfigured) |
| `devkit ops-notify` | Host-level sanitized severity-tiered alert relay (`urgent`/`action`/`info`, quiet hours, structured JSON for Telegram inline buttons) |
| `devkit deploy-watcher` | Pull-only GitOps deploy watcher with detached verify, build/snapshot/migrate hooks, rollback, and optional auto-incident filing |
| `devkit backup` | Online SQLite backup, snapshot retention pruning, and LaunchAgent log rotation (`status`, `run`, `install`) |
| `devkit smoke` | Lightweight synthetic smoke runner against an ephemeral `DEV_INFRA_SMOKE_DATA_DIR` |
| `devkit watchdog` | Bounded local HTTP health watchdog with restart budget, cooldown, and optional auto-incident filing |
| `devkit fleet` | Host-level project registry (`~/.config/dev-infra/projects.json`), shared defaults (`defaults show\|init`), discovery (`discover`), drift/PR fan-out (`sync [--apply] [--sync-labels] [--open-pr]`), and status dashboard (`status`, `register`, `unregister`) |
| `devkit live-checkout` | Provision independent `<project>-live` clone and migrate LaunchAgent plists (`status`, `init`, `migrate`) |
| `devkit proceed` | Global Hybrid 3-Stage `proceed` evaluator & `/proceed` slash command for `agy` conversations (`status`, `on`, `off`, `eval`, `prefs`, `remember`, `setup-key`; hooks stay always-on globally with fast tiered panel, Arbiter, Tier 2/3 Review Packet auto-PR, standing prefs, and throttled `ops-notify` alerts; disable with `DEVKIT_PROCEED=0`) |
| `devkit hook` | Antigravity lifecycle hooks (`main-checkout-guard`, `command-guard`, `roadmap-sync`, `proceed-question`, `proceed-stop`, `proceed-status`) |

## Verify

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 bin/devkit commit-safety --repo . --tracked
```
