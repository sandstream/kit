### Changed

- **The test-growth cap counts every test file, not only `src/**/*.test.ts`.** `scripts/test-growth.mjs`
  now matches `TEST_FILE`: `.test.`, `.spec.` and `.test-support.` files in any language (`.tsx`
  included), files under `test/`, `tests/` and `__tests__/`, Python's `test_*.py`, `test-*.py` and
  `*_test.py`, and Go's `*_test.go`. It had missed the 19 `packages/**` tests and both Python tests
  in kit's own tree. `src/test-growth-script.test.ts` now lists every tracked file that imports a
  test framework and fails if the cap does not count one. Found in kit-research
  `review-loop-scope-creep-vs-kit` (G3).
