### Added

- **`[tests] require_smoke = true` turns on the `smoke test present` row of `kit check`.** The row
  existed in `src/check-tests.ts`, but no caller except a test set `requireSmoke`, so no command
  could show it, while the header of `src/check-tests.ts` said no `.kit.toml` key configures the
  check and an earlier CHANGELOG entry said the tests check looks for an `@smoke` spec. With the
  key set, `kit check`, `kit review` and the MCP `kit_check` tool show the row: it warns when no
  spec tagged `@smoke` is under `e2e/`, `tests/e2e/` or `smoke/`, and fails under
  `--enforce-tests`. Unset, the row does not appear. kit reads the files and runs no test runner.
  Found by the kit-research note `review-loop-scope-creep-vs-kit` (follow-up 2026-12-14, O4).

### Fixed

- **The smoke search sees spec files.** It reused the unit-test coverage walk, which leaves out
  `.spec.ts` and `.test.ts` files, so a Playwright `e2e/home.spec.ts` tagged `@smoke` was never
  found and the row could not pass. It now walks spec and test files (`.ts`, `.tsx`, `.js`,
  `.jsx`, `.mjs`, `.cjs`) under the three directories.
