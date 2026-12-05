---
name: worktree-pr
description: >-
  Use this skill when starting or finishing code, config, or doc changes in any
  repo configured with .dev-infra.json so work runs in an isolated linked git
  worktree and ships cleanly via devkit ship-pr or devkit land-branch.
---

# Worktree-First PR Workflow

Keep the primary repository checkout clean on `main` (enforced by `devkit-main-checkout-guard`) so parallel sessions, deploy watchers, and backups never collide on disk.

## Phase 1: Create an Isolated Linked Worktree

1. Inspect `.dev-infra.json` for `paths.worktree_root` (default `../<project>-work`) and `default_branch` (`main`).
2. Create a linked worktree branched from `origin/main` (or `main` if offline):
   ```sh
   git fetch origin main
   git worktree add ../<project>-work/<slug> -b <type>/<slug> origin/main
   ```
   Use branch prefixes `feat/<slug>`, `fix/<slug>`, `ops/<slug>`, or `eval/<slug>`.
3. Perform all file edits, tests, and commits inside `../<project>-work/<slug>`.
4. Prefer `grep` or `git grep` inside the macOS Terminal Sandbox (`rg` is not on the default sandbox `PATH`).

## Phase 2: Verify Before Asking for Approval

Inside the linked worktree:
1. Run `~/Projects/dev-infra/bin/devkit commit-safety --staged` (0 findings required).
2. Run the project's configured `verify.tier1` command (or `verify.tier0` if `tier1` is unset).
3. Commit cleanly on the feature branch.
4. Preview shipping offline without mutating Git or GitHub:
   ```sh
   ~/Projects/dev-infra/bin/devkit ship-pr --ship --dry-run --no-fetch
   ```
5. Present the **5-line Review Packet** and wait for explicit owner approval before pushing or merging.

## Phase 3: Ship After Owner Approval

- **Default parallel PR flow (on `"approve"` / `"ship it"`):**
  ```sh
  ~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree
  ```
- **Direct local merge fallback (only when owner explicitly requests `"merge only"` / `"no push"`):**
  Follow the `land-branch` skill.
