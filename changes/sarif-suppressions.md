### Fixed

- **The SARIF reader uses suppression reasons and reports `kind: review` as a warning.** Kit applies accepted suppressions when every mark has a valid justification. `kit ingest --json` counts suppressed results and results kept because a justification was invalid or missing.
