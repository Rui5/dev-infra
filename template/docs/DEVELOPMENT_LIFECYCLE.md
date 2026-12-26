# Shared Development Lifecycle Template

Copy or initialize via `devkit init <dir> --project <slug> --repo <owner/repo>`.

## 1. Worktree-First Development

- Keep `~/Projects/<project>` clean on `main`.
- Develop in `~/Projects/<project>-work/<slug>` on `feat/<slug>`, `fix/<slug>`, `ops/<slug>`, or `eval/<slug>`.
- Preview offline with `devkit ship-pr --ship --dry-run --no-fetch`.

## 2. Review Packet (5 Lines)

1. What changed & why
2. Risk tier & security impact
3. Exact checks run & results (including skips)
4. Remaining manual owner gates
5. Rollback procedure

## 3. Verification & Safety

- Always pass `devkit commit-safety --staged` (0 findings).
- Run the project's configured `verify.tier1` before requesting approval.
- After approval (or automatically for verified Tier 2/3 PRs when enabled), ship via `devkit ship-pr --ship --cleanup-worktree` (default) or `devkit land-branch <branch>` (local merge-only).
- Activate host-wide proactive orchestration with `devkit autopilot discover --register` and `devkit autopilot install --load` (after owner approval).
