### Fixed

- **`kit prove-fix` no longer calls a changed environment a proven fix.** It ran the test once on the
  new code and once on the old, so a test that failed the second time for any other reason (a service
  that updated itself, a file the first run left behind, a flaky test) read as proof, even with no fix
  in the change. It now runs the test on the new code once more and refuses when that run fails. A
  proof takes one more test run.
