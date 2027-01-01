### Added

- **Gate-fire proof overview and staleness (`kit gate-test status`).** Adds a per-agent and
  per-program proof overview showing the last recorded refusal, timestamp, folder, and settings
  folder—never reporting working from hook configuration alone. Recorded proofs now fingerprint the
  active hook file(s) and settings folder, and automatically go stale when kit's version changes,
  a hook file changes, the settings folder changes, or after 7 days.
