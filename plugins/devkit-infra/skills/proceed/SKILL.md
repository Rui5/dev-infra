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

1. If the user asked for an explicit pause or the pending question crosses a
   hard owner boundary, stop and ask the owner directly.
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
