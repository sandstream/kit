### Fixed

- **`kit check` no longer says the `tests` dimension executes the code.** The scope line counted
  every `tests` row as running code, so a tests-only run printed "1 executes it". The `tests`
  check only looks for a sibling `.test` file and an `@smoke` spec; it runs no test runner. No
  `kit check` dimension runs the code under test today, so the line now says "none execute the
  code" for every run. `src/tier-notice.test.ts` pins the empty list with the measured reason
  and checks real `checkTests` rows.
