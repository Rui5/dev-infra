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
3. Perform all file edits, tests, and commits inside `../<project>-work/<slug>`. Keep **one vertical slice per PR** so changes stay cleanly within LOC caps (`max_non_test_loc` / `tier1_waiver_max_non_test_loc`) rather than bundling multi-slice mega-PRs.
4. Prefer `grep` or `git grep` inside the macOS Terminal Sandbox (`rg` is not on the default sandbox `PATH`).

## Phase 2: Verify Before Handing Off

Inside the linked worktree:
1. Run `~/Projects/dev-infra/bin/devkit commit-safety --staged` (0 findings required).
2. Run the project's configured `verify.tier1` command (or `verify.tier0` if `tier1` is unset).
3. Commit cleanly on the feature branch.
4. Preview shipping offline without mutating Git or GitHub:
   ```sh
   ~/Projects/dev-infra/bin/devkit ship-pr --for-review --dry-run --no-fetch
   ```
5. **Default autonomous handoff (when `guards.allow_for_review_handoff: true`):** Hand the verified branch straight into the autonomous `devkit reviewer` + CI + Tier 1–3 safety gate pipeline (creates/reuses a Draft PR labeled `review:needed`, never posts `/ship`):
   ```sh
   ~/Projects/dev-infra/bin/devkit ship-pr --for-review
   ```
6. If `allow_for_review_handoff` is disabled or direct owner merge is needed, present the **5-line Review Packet** and wait for explicit owner approval before pushing or merging.

## Phase 3: Ship After Owner Approval (or Autonomous Tier 1–3 Gate)

- **Default parallel PR flow (on `"approve"` / `"ship it"` / `"proceed"` / `/proceed`):**
  ```sh
  ~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree [--worktree <path>]
  ```
  For already-pushed `--for-review` PR(s) (single or multiple), running `devkit ship-pr --ship --cleanup-worktree [--worktree <path>]` reuses each open Draft PR and posts `/ship` to trigger serialized auto-merge (or post `/ship` directly via `gh pr comment <pr> --repo <owner/repo> --body /ship` if a worktree was already cleaned up).
- **Autonomous fleet loop:** Run `devkit autopilot discover --register` once, then `devkit autopilot run --once` (or `devkit autopilot install --load` after owner approval) to automate PR review, CI/rebase self-healing, Tier 1-safe/2/3 auto-ship, deploy-watching, and health watchdogs.
- **Direct local merge fallback (only when owner explicitly requests `"merge only"` / `"no push"`):**
  Follow the `land-branch` skill.
