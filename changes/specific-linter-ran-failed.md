### Fixed

- **A per-language linter that is installed but failed is no longer reported as "not installed".**
  `kit standards` treated a linter that exited non-zero with nothing it could parse as missing, and
  the row said `eslint not installed`. In a project linted with biome (no eslint config), eslint
  10.15.0 was on PATH and exited 2 with *"ESLint couldn't find an eslint.config.\* file"*. The row
  now says `eslint ran and exited 2 without a report:` followed by the first lines of its stderr
  (control characters removed, capped). It is still a setup gap that `--enforce` fails; only a
  binary that is absent or never started keeps the "not installed" wording
  (`src/standards-specific-run-failure.ts`). Found by the kit-research note
  `review-loop-scope-creep-vs-kit` (follow-up 2026-12-14).
