# Shared Engineering & Local Mac Defaults (`dev-infra`)

These defaults apply across repositories configured with `.dev-infra.json`. Repository-level `AGENTS.md` files take precedence when stricter rules apply.

## Workspace & Branch Hygiene

- Keep each project's primary checkout clean on its default branch (`main`). Perform all code, config, and doc edits inside a linked Git worktree under `paths.worktree_root` (`../<project>-work/<slug>`).
- Use vertical, reviewable branches (`feat/<slug>`, `fix/<slug>`, `ops/<slug>`, `eval/<slug>`).
- Never push, merge to `main`, or trigger production reloads without explicit owner approval (except verified Tier 2/3 autopilot auto-ship configured by the repository).
- **Risk-Tiered Autonomy:** Tier 1 (`risk:high`, `high_risk_paths`, or exceeding `max_non_test_loc`) always requires explicit owner `/approve-design` / `/ship` approval. Tier 2 (standard features up to `max_non_test_loc`) and Tier 3 (low-risk fixes up to `tier3_max_non_test_loc`) may auto-ship when a repository enables `tier2_auto_ship` / `tier3_auto_ship` and CI (plus fallback dispatcher) independently verifies non-fork PR, `commit-safety` (0 findings), `tier0-ci` green, `devkit smoke` pass, 0 `high_risk_paths`, LOC cap, and a matching read-only `devkit reviewer` `review:passed` marker for the exact `headRefOid`.
- **Proactive Autopilot & Worktree Freedom:** Inside linked Git worktrees, safe local development commands (`git add/commit/rebase/stash`, `pytest`, `unittest`, `ruff`, `mypy`, safe `&&` chains) run without prompt friction while primary checkouts, sensitive paths, `git push`, `rm`, `sudo`, and `launchctl` remain strictly guarded. `devkit autopilot` coordinates outbound `devkit dispatch` (auto-merge fallback, CI/rebase self-healing, roadmap auto-promotion, issue auto-triage, coder/reviewer loop, and idle-time `devkit scout`), `deploy-watcher`, and `watchdog` across registered repos.
- **Semantic Decision Gate (`gemini-decision-2`):** When configured via `GEMINI_API_KEY` or `0600` `~/.config/dev-infra/gemini-decisions.json` (and `decisions.enabled: true`), `devkit decisions` runs zero-output-token semantic checks across issue triage, monotonic PR pre-ship safety (may only escalate to Tier 1, never downgrade deterministic checks), design fast-path promotion, and Scout proposal scoring/deduping. Outgoing payloads pass `commit-safety` scrubbing, and missing keys or API failures fall back gracefully to the deterministic + `agy` workflow.
- **Fleet Fan-Out (`defaults.json`, `@v1`, `fleet sync`):** Shared policy defaults in owner-only `0600` `~/.config/dev-infra/defaults.json` (`devkit fleet defaults show|init`) merge into `.dev-infra.json` while repo-level settings always win (`inherit_host_defaults: false` opts out). `.github/workflows/float-v1-tag.yml` fast-forwards the `v1` tag after `verify` passes on `dev-infra` `main`. `devkit fleet discover` registers adopted repos, and `devkit fleet sync [--apply] [--sync-labels] [--open-pr]` reports drift, syncs standard labels, and opens reviewable worktree PRs (always Tier 1, never auto-`/ship`ped).

## Safety & Verification

- Keep real credentials, personal records, runtime databases, and private data directories outside Git and agent prompts. Use synthetic fixtures in tests and issues.
- Run `devkit commit-safety --staged` (0 findings) and the repository's configured verification suite before presenting a review packet.
- Inside the macOS Terminal Sandbox, `/opt/homebrew/bin` and `~/.local/bin` are omitted from the default `PATH`: prefer `grep` or `git grep` over `rg`, and prepend `PATH="$HOME/.local/bin:$PATH"` when running `git commit` with `devkit` pre-commit hooks (or invoke `~/Projects/dev-infra/bin/devkit` directly).
- Present every review handoff as a concise **5-line Review Packet** (what changed & why, risk tier & security impact, exact checks run including skips, remaining manual owner gates, rollback procedure).
