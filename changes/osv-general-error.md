### Fixed

- **The `osv-scanner (deps)` row names osv-scanner's general error and what it logged.** In 5 of
  197 repos of the kit-research sweep of 2026-12-04 the row said only "scanner failed with exit code
  127", which read as a shell's "command not found". kit runs osv-scanner without a shell, by its
  resolved path; 127 is osv-scanner's own general-error code, which it returns whenever it logged an
  error, even after printing its report. The row now says so and quotes the last line osv-scanner
  wrote to stderr, and a report that names its sources counts as partial coverage instead of none.
