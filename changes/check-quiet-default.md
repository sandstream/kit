### Changed

- **`kit check`'s default report starts with the summary and lists only what needs attention.**
  The summary line now comes first, then the failing rows, then the warnings. Passing rows are
  hidden, and the checks that could not run are one count line that points to
  `kit check --verbose`. Rows of one category that say the same thing share a line,
  so eight tools that are not installed take one line. *HITL required* blocks that share a cause are
  merged: one missing trivy printed two identical blocks. Setup gaps are listed under their own
  heading, apart from the decisions a person has to make. `kit check --verbose` prints every table
  as before. `--json` and the exit code do not change. On kit's own repository the report went
  from 234 lines to 137, with the summary at line 23 instead of 149; on a 7-line fixture it went
  from 141 lines to 69. `kit setup` ends with this report too. Found in kit-research
  `human-needs-genie-needs-vs-kit` (A5).
