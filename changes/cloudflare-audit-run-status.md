### Fixed

- **`kit ingest cloudflare-audit` fails a run that does not say it finished, instead of reading
  its findings as complete.** It read only `findings.json`, so a run the skill marked
  `run_status: "incomplete"` beside a valid (often empty) findings file printed "0 finding(s)"
  and exited 0. kit now also reads `run-metadata.json` and `coverage-ledger.json` from the same
  directory (it accepts the run directory too). A missing or unreadable file, a `run_status`
  other than `complete` (including an unknown value or none), or a ledger unit left `deferred`,
  `blocked`, `planned`, `in_progress` or `candidate` exits 1 with `reportGap: "partial"` and names
  the status or the units. The findings that such a run did report are still printed, in `--json`
  too, under a header that calls them a floor, not the whole picture. A complete run reads as
  before. Found by kit-research
  `cloudflare-security-audit-skill-vs-kit` and `rig-reviewers-plan`.
