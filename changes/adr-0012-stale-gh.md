### Fixed

- **ADR-0012 no longer lists the GitHub actions kit#1148 refuses as passing.** Its "What kit does
  not enforce" section still named `gh pr merge`, the merge endpoint, `gh secret set`,
  `gh variable set`, `gh workflow run` and `gh auth token`, which `gate-bash` has refused since
  kit#1148 (`src/gh-token-actions.ts`). They move to "What kit enforces today", measured again on
  `main`, with `src/gh-token-actions.test.ts` added to `enforced_by:`. What still passes stays listed,
  and class 5 now names it: `gh repo edit`, `gh api` writes to repository settings, branch
  protection and Actions permissions, and `gh run rerun`. The ADR stays proposed. Found by
  kit-research `decision-sweep-2026-12-04`.
