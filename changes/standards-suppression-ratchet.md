### Added

- **`kit standards` counts suppression comments per file and freezes the counts.** A new general
  gate, `suppressions (comment markers)`, counts the comments that switch a check off
  (`nosemgrep`, `eslint-disable*`, `@ts-ignore`/`@ts-expect-error`/`@ts-nocheck`, `# noqa`,
  `# nosec`, `# type: ignore`, `NOLINT`, `trivy:ignore`, `hadolint ignore`, `gitleaks:allow`,
  `trufflehog:ignore`, `kit-ignore`, `kit-self-audit: allow-…` and more; one table,
  `SUPPRESSION_MARKERS`). `kit standards freeze` and `kit baseline freeze` record each file's count
  in `.kit-baseline.json` under `standards.suppression_metrics`. A count may fall; a rise, or a
  marker in a file with no frozen count, is a new finding that warns, and fails under `--enforce`.
  Before, a new suppression cost nothing and nothing counted it. Matching is text only, with no
  parser and no model; a marker counts only when it starts a comment, so markers inside string
  literals (test fixtures) and prose about markers are not counted. Test files count in the same
  ratchet. A project that runs `kit standards --enforce` without a frozen count fails on every file
  with a marker until it runs `kit standards freeze`. See `docs/CODE_METRICS.md`.
