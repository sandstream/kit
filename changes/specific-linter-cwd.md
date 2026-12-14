### Fixed

- **The per-language linters of `kit standards` run in the project they measure.**
  `checkStandardsSpecific` took a `cwd`, found eslint, tsc, ruff, mypy and the rest in that
  project's `node_modules/.bin` or on PATH, and then ran them in kit's own working directory. A
  caller whose `cwd` differs from the process's, such as `kit_review` over MCP, got the answer for
  the wrong tree: on a TypeScript fixture with two strict-mode errors, `tsc --noEmit` reported
  "2 new finding(s)" when called from the fixture and "pass, no findings" with the same `cwd`
  from another directory. The linter now runs with `cwd` set (`src/check-standards-specific.ts`;
  `src/check-standards-specific-cwd.test.ts`, skipped on Windows because its fixture linter is a
  `#!` script). Found by the kit-research note `review-loop-scope-creep-vs-kit` (follow-up
  2026-12-14).
