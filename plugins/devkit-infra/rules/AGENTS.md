# Shared Engineering & Local Mac Defaults (`dev-infra`)

These defaults apply across repositories configured with `.dev-infra.json`. Repository-level `AGENTS.md` files take precedence when stricter rules apply.

## Workspace & Branch Hygiene

- Keep each project's primary checkout clean on its default branch (`main`). Perform all code, config, and doc edits inside a linked Git worktree under `paths.worktree_root` (`../<project>-work/<slug>`).
- Use vertical, reviewable branches (`feat/<slug>`, `fix/<slug>`, `ops/<slug>`, `eval/<slug>`).
- Never push, merge to `main`, or trigger production reloads without explicit owner approval.
- **Risk-Tiered Autonomy:** Tier 1 (`risk:high`) and Tier 2 feature PRs always require explicit owner `/approve-design` / `/ship` approval. Tier 3 low-risk PRs may auto-ship *only* when a repository explicitly enables `enable_tier3_auto_ship` and CI independently verifies non-fork PR, `commit-safety` (0 findings), `tier0-ci` green, `devkit smoke` pass, 0 `high_risk_paths`, LOC cap, and a matching read-only `devkit reviewer` `review:passed` marker.

## Safety & Verification

- Keep real credentials, personal records, runtime databases, and private data directories outside Git and agent prompts. Use synthetic fixtures in tests and issues.
- Run `devkit commit-safety --staged` (0 findings) and the repository's configured verification suite before presenting a review packet.
- Inside the macOS Terminal Sandbox, `/opt/homebrew/bin` and `~/.local/bin` are omitted from the default `PATH`: prefer `grep` or `git grep` over `rg`, and prepend `PATH="$HOME/.local/bin:$PATH"` when running `git commit` with `devkit` pre-commit hooks (or invoke `~/Projects/dev-infra/bin/devkit` directly).
- Present every review handoff as a concise **5-line Review Packet** (what changed & why, risk tier & security impact, exact checks run including skips, remaining manual owner gates, rollback procedure).
