---
name: land-branch
description: >-
  Use this skill when preparing a branch for review or landing an owner-approved
  branch via devkit ship-pr (default PR auto-merge) or devkit land-branch (local
  fast-forward merge).
---

# Land Branch Workflow

Nothing posts `/ship` or merges to `main` before the owner reviews the 5-line Review Packet and explicitly approves (`"approve"`, `"ship it"`, `"proceed"`, or `/proceed`) — or the PR clears the autonomous Tier 1-safe / Tier 2 / Tier 3 reviewer + CI gates.

## Autonomous Review Handoff (No `/ship`)

When `guards.allow_for_review_handoff: true`, run from inside a linked worktree (one vertical slice per PR) to hand a verified branch into the autonomous Reviewer + CI + safety-gate pipeline:

```sh
~/Projects/dev-infra/bin/devkit ship-pr --for-review
```

This verifies the branch (never accepts `--verify-tier none`), pushes `--force-with-lease`, opens or reuses a Draft PR, and applies `review:needed` (removing `review:changes-requested` only if present; never posts `/ship`, never cleans up the worktree).

## Default Path: Parallel GitHub PR Auto-Merge

Run from inside the linked worktree once explicitly approved (`"approve"`, `"ship it"`, `"proceed"`, or `/proceed`):

```sh
~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree
```

This verifies the configured Tier 1 checks, auto-rebases onto `origin/main` if behind (aborting cleanly on conflicts), pushes `--force-with-lease`, opens or reuses a GitHub PR, posts `/ship` to trigger serialized squash auto-merge, and removes the linked worktree.

## Fallback Path: Local Fast-Forward Merge (`"merge only"` / `"no push"`)

Only when the owner explicitly requests local landing and the primary checkout is clean on `main`:

1. Remove the temporary linked worktree (keeping the local branch):
   ```sh
   git worktree remove ../<project>-work/<slug>
   ```
2. Preview first, then land from the primary checkout:
   ```sh
   ~/Projects/dev-infra/bin/devkit land-branch <type>/<slug> --dry-run
   ~/Projects/dev-infra/bin/devkit land-branch <type>/<slug>        # add --push only if explicitly approved
   ```
3. Confirm `git status --short --branch` in the primary checkout remains clean on `main`.
