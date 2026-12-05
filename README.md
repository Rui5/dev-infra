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
| `devkit init` | Scaffold `.dev-infra.json`, reusable GitHub caller workflows, PR template, and docs |
| `devkit commit-safety` | Scan `--staged`, `--tracked`, `--worktree`, `--paths`, or `--range` for secrets/emails/binaries/paths (`--install-hook` for pre-commit) |
| `devkit ship-pr` | Verify, auto-rebase, push, open/reuse PR, post `/ship`, and clean up linked worktree |
| `devkit land-branch` | Local fast-forward merge with range commit-safety, verification, rollback, and optional `--push` |
| `devkit roadmap-sync` | Two-way split-ownership sync between `docs/ROADMAP.md` and GitHub Issues (`roadmap-to-issues`, `issues-to-roadmap`, `check`) |
| `devkit autofix` | Bounded Red → SHA-frozen Green → Review → Draft PR worker & read-only mini-design worker (`status`, `run`, `reset`, `install`) |
| `devkit ops-notify` | Host-level sanitized macOS + external alert relay (`status`, `send`) |
| `devkit deploy-watcher` | Pull-only GitOps deploy watcher with detached worktree verify, risk-tiered reload, and rollback (`status`, `run`, `reset`, `install`) |
| `devkit watchdog` | Bounded local HTTP health watchdog with restart budget and alert cooldown (`status`, `run`, `install`) |
| `devkit live-checkout` | Provision independent `<project>-live` clone and migrate LaunchAgent plists (`status`, `init`, `migrate`) |
| `devkit hook` | Antigravity lifecycle hooks (`main-checkout-guard`, `command-guard`, `roadmap-sync`) |

## Verify

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
python3 bin/devkit commit-safety --repo . --tracked
```
