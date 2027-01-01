### Added

- **Fact-based `not_checked` list in PR review receipts and readable receipt page (`kit review receipt-page`).**
  Published receipts now record a deterministic, signed `not_checked` list covering skipped checks,
  missing tools, platforms that did not run in CI, gates without a fresh `kit gate-test` proof, and
  missing human approval—or explicitly note what could not be observed. `kit review receipt-page`
  renders one self-contained page in Swedish (`--lang sv`) or English (`--lang en`), in Markdown or
  standalone HTML, so a non-coder can immediately see what was not checked.
