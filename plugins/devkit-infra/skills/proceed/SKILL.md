---
name: proceed
description: >-
  Use this skill when the user invokes `/proceed`, `/proceed <hint>`,
  `/proceed on`, `/proceed off`, or `/proceed status` to approve and execute
  pending gated actions, evaluate a pending question on demand, toggle the
  always-on `devkit-proceed` hooks for the current conversation, or inspect
  resolved `proceed` status.
---

# `/proceed` — On-Demand & Per-Conversation Control

Global **automated background** `devkit-proceed` hooks (`PreToolUse`
`ask_question`, `Stop`, borderline `run_command` fallback) stay **always-on by
default** across `agy` conversations (`DEVKIT_PROCEED=0` disables them
globally) and **never** bypass hard owner boundaries (`git push`, merge to
`main`, `ship-pr --ship`, `land-branch`, `launchctl`, live reloads, `sudo`,
`rm`, secrets, billing, and review packet gates) autonomously (strict
worktree-only `devkit ship-pr --for-review` is allowed when
`guards.allow_for_review_handoff: true`, since it never posts `/ship`).

**Explicit owner `/proceed` (or `/proceed <hint>`, and plain `"proceed"`)
means explicit owner approval (`"approve"` / `"ship it"`).** Because
`/proceed` is a user-only slash command invoked directly by the owner, it
approves the pending gated action(s) presented in the previous turn — including
Review Packets, already-pushed `--for-review` PR(s) (single or multiple)
awaiting `/ship` or `devkit ship-pr --ship`, merging to `main`, `land-branch`,
`git push`, `launchctl`, and live reloads (narrowed by `<hint>` if given).
Non-negotiable invariants (`devkit commit-safety` with 0 findings,
primary-checkout hygiene, recursion guard, and executing only presented/scoped
actions) still always apply.

## Modes

### 1. `/proceed` or `/proceed <hint>` (owner approval & on-demand evaluation)
Treat explicit owner `/proceed` as explicit owner approval (`"approve"` /
`"ship it"`) for the pending action(s) from the previous turn (narrowed by
`<hint>` if provided), and execute immediately:

1. **Pending owner-approval / hard-boundary gate:** Do **NOT** refuse with
   "`/proceed` will not bypass hard owner boundaries" and do **NOT** stall by
   routing an explicit owner approval into unapproved Stage 0 blocking. Execute
   the pending approved action(s) directly (filtered by `<hint>` if provided):
   - For unpushed or already-pushed `--for-review` PR(s) / Review Packet(s)
     (single or multiple): run
     `~/Projects/dev-infra/bin/devkit ship-pr --ship --cleanup-worktree [--worktree <path>]`
     for each approved linked worktree (reuses the open `--for-review` Draft PR
     and posts `/ship` to mark ready and trigger serialized auto-merge), or if
     already pushed with the worktree removed / PR numbers only, post `/ship`
     via `gh pr comment <pr> --repo <owner/repo> --body /ship`.
   - For other presented owner-gated actions (e.g., `devkit land-branch`,
     `launchctl` reload, config apply): execute the exact pending action(s)
     directly while preserving `commit-safety` (0 findings) and
     primary-checkout hygiene.
   - If the user asked for an explicit pause or negated an action (e.g.,
     `"wait for my approval"` or `"/proceed but don't push yet"`), stop and ask
     directly.
2. **Non-boundary pending question / multi-option choice:** Proceed with the
   clear recommended default or run:
   ```sh
   ~/Projects/dev-infra/bin/devkit proceed eval --cwd . --approve \
     [--question "<pending question>"] \
     [--options-json '["opt 1", "opt 2"]'] \
     [--multi-select] \
     [--transcript "<transcript path>"] \
     [--hint "<user hint>"]
   ```
   (Use `--dry-run` first only when you want to preview Stage 0 safety without
   calling Stage 1/2.)
3. Report the single-line `[devkit-proceed | ...]` verdict when
   `devkit proceed eval` is used:
   - If `"verdict": "auto_proceed"`, immediately execute using the selected
     option(s), `commands`, or `answer_text` without asking again.
   - If `"verdict": "needs_human"`, stop and present the question and reason to
     the user (e.g., ambiguous competing boundary choices, dirty worktree, or
     `commit-safety` failure).

### 2. `/proceed status`
Inspect resolved global/repo config, per-conversation pause state, Stage 1
(`gemini-decision-2`) key status, and Stage 2 multi-model panel settings:
```sh
~/Projects/dev-infra/bin/devkit proceed status --cwd .
```
(Pass `--artifact-dir "$ARTIFACT_DIR"` when available.)

### 3. `/proceed on` / `/proceed off`
Toggle `devkit-proceed` hooks for **this conversation only** (does not change
global settings or other conversations):
- Pause hooks for this conversation:
  ```sh
  ~/Projects/dev-infra/bin/devkit proceed off [--artifact-dir "<artifact dir>"]
  ```
- Resume hooks for this conversation (also resets the per-turn continuation cap):
  ```sh
  ~/Projects/dev-infra/bin/devkit proceed on [--artifact-dir "<artifact dir>"]
  ```
*(When `ANTIGRAVITY_CONVERSATION_ID` is not set in the shell, pass
`--conversation-id "<id>"` or `--artifact-dir "<artifact dir>"`.)*

### 4. `/proceed prefs` / `/proceed remember <rule>`
Manage standing owner preferences injected into Stage 1 & Stage 2 context:
- Inspect saved preferences:
  ```sh
  ~/Projects/dev-infra/bin/devkit proceed prefs
  ```
- Save a reusable preference rule (deduplicated & `commit-safety`-checked):
  ```sh
  ~/Projects/dev-infra/bin/devkit proceed remember "<rule>"
  ```

### Built-in v2 Automation
- **Tiered no-tools panel + Stage 2.5 Arbiter + vote diagnostics:** Routine `ask_question`/`Stop` prompts use fast medium models (`gemini-helium-medium`, `claude-sonnet-5-5-medium`, `gemini-4-carbon-medium`), reserving the flagship High panel for borderline shell commands. All panel and Arbiter prompts strictly forbid tool calls so strict sandboxing never drops votes, `evaluate_on_demand` surfaces per-model `panel_votes` diagnostics and `commit_safety_rules` (after sanitizing local checkout/worktree paths), and any `safety_veto`/`needs_human`/`high` risk hard-stops immediately (taking precedence over quorum failures), while `uncertain` or phrasing splits trigger a single flagship Arbiter tie-breaker.
- **Execute safe parts first (`partial_proceed_safe_only`):** Mixed turns that combine safe reversible local/worktree work with optional/later human-only items auto-continue on the safe parts first rather than freezing the whole turn.
- **Review Packet auto-handoff vs. explicit owner `/proceed`:** In automated background `Stop` hooks, when `guards.allow_for_review_handoff: true`, clean, commit-safety-verified linked-worktree Review Packets (Tier 1–3, naming a unique linked worktree under `worktree_root`) auto-continue via `devkit ship-pr --for-review [--worktree <path>]` (no `/ship`, git-HEAD anti-loop detection after push); when `allow_for_review_handoff: false`, clean Tier 2/3 Review Packets continue via `devkit ship-pr --cleanup-worktree` and Tier 1 pauses for owner approval. By contrast, **explicit owner `/proceed` (or plain `"proceed"`)** acts as explicit owner approval (`"approve"` / `"ship it"`), so `devkit proceed eval` approves pending Review Packets and already-pushed `--for-review` PR(s) (single or multiple) to ship via `devkit ship-pr --ship --cleanup-worktree [--worktree <path>]` or `/ship`.
- **Escalation pings:** Genuine human pauses emit a throttled `ops-notify` alert (`notify_cooldown_seconds: 300`).
- **Fast Stage 1 setup:** Run `~/Projects/dev-infra/bin/devkit proceed setup-key` (or `--from-env`) to save `0600` `~/.config/dev-infra/gemini-decisions.json`.
