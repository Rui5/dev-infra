---
name: idea-to-spec
description: >-
  Use this skill when turning a raw 1-paragraph product idea into a scoped
  docs/PRD.md with frontmatter metadata, vertical roadmap slices (M0 -> M1 -> M2),
  Day-0 bootstrap via devkit init --from-prd --bootstrap, and queued GitHub Issues
  via devkit roadmap-sync create-issues --apply.
---

# Idea-to-Spec Skill (`dev-infra`)

Turn a raw idea into a running, bootstrapped Python-first repo and a unified GitHub Issues backlog ready for the autonomous `devkit coder` ↔ `devkit reviewer` loop.

## Phase 1: Draft `docs/PRD.md`

- **Default (brief interview):** Ask at most 3–5 focused questions on target user, non-goals, data/privacy boundary, and stack template (`mcp-daemon`, `telegram-bot`, `python-cli`, or `base`).
- **`--auto-assume` mode (non-blocking):** Skip the interview, record explicit assumptions under `## Assumptions`, and proceed directly to writing `docs/PRD.md`.

Include YAML frontmatter at the top of `docs/PRD.md` so `devkit init --from-prd` can bootstrap automatically:

```yaml
---
project: my-app
repo: Rui5/my-app
template: mcp-daemon
owner: Rui5
---
```

Required sections:
1. `## Goals`
2. `## Non-Goals`
3. `## Assumptions` (explicit defaults if `--auto-assume` was used)
4. `## Data Model & Privacy Boundary` (`local_only` vs. shareable, synthetic test fixtures only)
5. `## Acceptance Criteria` (verifiable bullet conditions)
6. `## Vertical Slices` (`M0` walking skeleton → `M1` core loop → `M2` hardening & polish)

## Phase 2: Seed `docs/ROADMAP.md` & Bootstrap

1. Write numbered vertical slices into `docs/ROADMAP.md` with optional inline label tags:
   - `(risk:high)` — defaults to `auto:design` (mandatory owner design/merge gate)
   - `(risk:low)` — eligible for Tier 3 auto-ship once CI + `devkit smoke` + `devkit reviewer` pass
   - `(type:feature)` — runs Acceptance Tests → Implement → Verify & Smoke → Draft PR
2. Preview Day-0 bootstrap offline:
   ```sh
   devkit init --from-prd docs/PRD.md --bootstrap --dry-run
   ```
3. After owner confirmation (or inside an automated run), bootstrap:
   ```sh
   devkit init --from-prd docs/PRD.md --bootstrap
   ```

## Phase 3: Promote Vertical Slices into GitHub Issues

1. Preview issue creation and label inference offline:
   ```sh
   devkit roadmap-sync create-issues --repo-dir .
   ```
2. Create issues, deduplicate against existing titles, and link `[#N]` back into `docs/ROADMAP.md`:
   ```sh
   devkit roadmap-sync create-issues --repo-dir . --apply
   ```
3. Commit `docs/PRD.md` and `docs/ROADMAP.md` cleanly from a linked worktree. The host-wide `devkit autopilot` (or per-repo `devkit dispatch`) automatically promotes unlinked roadmap slices, triages owner issues, runs the `coder` ↔ `reviewer` loop, heals failing PR CI/conflicts, auto-ships Tier 2/3 PRs, and wakes `devkit scout` during idle time (leaving only Tier 1 for owner approval).
