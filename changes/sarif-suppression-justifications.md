### Fixed

- **SARIF suppressions require a valid justification.** Kit retains findings when an otherwise accepted suppression has a missing or invalid justification. `kit ingest --json` counts these findings in `unjustifiedSuppressions`.
