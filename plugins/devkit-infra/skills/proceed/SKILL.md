---
name: proceed
description: >-
  Use this skill when the user invokes `/proceed`, `/proceed <hint>`,
  `/proceed on`, `/proceed off`, or `/proceed status` to evaluate a pending
  question on demand, toggle the always-on `devkit-proceed` hooks for the
  current conversation, or inspect resolved `proceed` status.
---

# `/proceed` — On-Demand & Per-Conversation Control

Global `devkit-proceed` hooks stay **always-on by default** across `agy`
conversations (`DEVKIT_PROCEED=0` disables them globally). Hard owner
boundaries (`git push`, merge to `main`, `ship-pr --ship`, `land-branch`, `launchctl`,
live reloads, `sudo`, `rm`, secrets, billing, and review packet gates) are
never bypassed, even via `/proceed` (strict worktree-only `devkit ship-pr --for-review`
is allowed when `guards.allow_for_review_handoff: true`, since it never posts `/ship`).

## Modes

### 1. `/proceed` or `/proceed <hint>` (on-demand evaluation)
Evaluate the pending `ask_question` prompt or trailing plain-text question and
proceed immediately when safe:

1. If the user asked for an explicit pause or **all** pending work crosses a
   hard owner boundary (other than a clean linked-worktree Review Packet handoff
   via `devkit ship-pr --for-review`), stop and ask the owner directly. If a turn
   mixes safe local/worktree work with a deferred owner-only item (e.g., later
   merge to `main` or a human-only fact), **execute and verify the safe local work
   first** — or pass ONLY the safe pending decision to `devkit proceed eval`
   without bundling deferred boundary items — and pause afterward only for the
   remaining human-only gate(s).
2. Run:
   ```sh
   ~/Projects/dev-infra/bin/devkit proceed eval --cwd . \
     [--question "<pending question>"] \
     [--options-json '["opt 1", "opt 2"]'] \
     [--multi-select] \
     [--transcript "<transcript path>"] \
     [--hint "<user hint>"]
   ```
   (Use `--dry-run` first only when you want to preview Stage 0 safety without
   calling Stage 1/2.)
3. Report the single-line `[devkit-proceed | ...]` verdict returned in JSON:
   - If `"verdict": "auto_proceed"`, immediately execute using the selected
     option(s) or `answer_text` without asking again.
   - If `"verdict": "needs_human"`, stop and present the question and reason to
     the user.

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
- **Review Packet auto-handoff (`--for-review` / Tier 2–3):** When `guards.allow_for_review_handoff: true`, both the `Stop` hook and explicit `/proceed` (`devkit proceed eval`) detect clean, commit-safety-verified linked-worktree Review Packets — including from primary-checkout sessions when the Review Packet names a unique linked worktree under `worktree_root` (Tier 1–3, even with `"approve" / "ship it"`, `ship-pr --dry-run`, or `merge to main` wording, and zero non-PR hard boundaries) — and auto-continue via `devkit ship-pr --for-review [--worktree <path>]` (with git-HEAD anti-loop detection after push) so CI + `devkit reviewer` + `tier1_safety` evaluate it automatically without posting `/ship` or merging directly to `main`; when `allow_for_review_handoff: false`, clean Tier 2/3 Review Packets continue via `devkit ship-pr --cleanup-worktree` and Tier 1 pauses for owner approval.
- **Escalation pings:** Genuine human pauses emit a throttled `ops-notify` alert (`notify_cooldown_seconds: 300`).
- **Fast Stage 1 setup:** Run `~/Projects/dev-infra/bin/devkit proceed setup-key` (or `--from-env`) to save `0600` `~/.config/dev-infra/gemini-decisions.json`.
