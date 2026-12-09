### Fixed

- **`kit adr derive` no longer proposes a rule that an accepted ADR already enforces.** On kit's
  own repo it proposed "utils never imports commands", although ADR-0006 already forbids every
  `../` import from `src/utils/**`. Derive now skips a candidate when an accepted ADR's
  `forbid_import` rule matches the import and covers every file in the candidate's scope. It
  prints how many it skipped and the ADR that enforces each, and `--json` lists them under
  `skipped`.
