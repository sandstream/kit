### Added

- **`kit scope` names changes to the test oracle.** A fix that makes its own test pass by weakening
  the test read as ordinary test lines: a branch that swapped `assert add(1, 2) == 3` for
  `assert True` and added `collect_ignore = ["tests"]` to `conftest.py` printed only "tests 33%".
  `kit scope` now prints a *Test oracle?* line for a test file that loses assertions, an assertion
  that cannot fail, an added skip, xfail or `.only` marker, and a test-runner config line that
  picks or ignores tests (`--json`: `testOracle`). Report only. `[review] flag_test_oracle = true`
  makes any such change exit 1, so a person looks. Python, JavaScript/TypeScript and plain Go. From
  kit-research `claude-ship-vs-kit` (follow-up 2026-12-12), after Anthropic's PR-review cookbooks,
  which refuse a fix that touches test files.
