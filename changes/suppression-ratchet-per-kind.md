### Changed

- **The suppression ratchet now freezes a count per file and marker kind, so swapping one kind of
  suppression for another fails.** Before, `standards.suppression_metrics` held one total per file
  (`src/x.ts|suppressions=2`), and a file that dropped an `eslint-disable` and gained a
  `nosemgrep` read as baseline-frozen. Now each kind has its own entry
  (`src/x.ts|suppressions:eslint=1`, `src/x.ts|suppressions:semgrep=1`), and a kind that rises, or
  a kind the file had no entry for, is a new finding even when the total is unchanged. An existing
  baseline does not start to fail: an old `file|suppressions=N` entry is still read as one total,
  as before. To move to per-kind entries, run `kit standards freeze` (or `kit baseline freeze`)
  once and review the baseline diff; it freezes the current counts. A kit release older than this
  one reads per-kind entries as no entry, so do not regenerate the baseline while a CI job still
  pins an older kit. Found in kit-research `envy-ast-misra-deviation-records-vs-kit`.
