### Fixed

- **`kit check`'s summary line counts every row `--json` reports.** It counted tools, services,
  secrets, security and deploy only, so hooks, lock files, tests, skills and the search provider
  were left out: on kit's own repository it read `33/82 passed` where `--json` said 34 of 86, and
  a run whose only failure was a git hook printed "no checks applied here". The line now counts
  the same rows as `--json`: its passed, total and could-not-run equal the JSON summary's, and
  every failing or warning row is a setup gap, an incomplete check or a real issue.
