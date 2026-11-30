### Changed

- **`kit ingest` and `kit scan` keep a SARIF result visible when its accepted suppression gives no
  reason.** An `external` or unspecified suppression must carry a `justification` of at least eight
  characters, or the result stays a failing finding and its count is reported. A source comment
  (`kind: "inSource"`), such as Semgrep's `// nosemgrep`, still suppresses the result: Semgrep
  1.184.0 writes these marks with no justification. `kit ingest` prints a warning with their count
  and reports it as `inSourceSuppressions` in JSON. Migration: add a `justification` to accepted
  `external` suppressions, or fix or reject the finding. Source comments need no change.
