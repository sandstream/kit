### Fixed

- **`--read-only` now writes only what its banner says.** The banner said "all writes will be
  refused", yet `kit check --read-only` created `~/.kit/memory.db`, `~/.kit/device-id`, the update
  and tool-currency caches, and the audit log. Read-only mode now skips the findings ledger (memory
  store and device id), the update-check cache, the tool-currency refresh and hint markers. It keeps
  the audit log, because a refusal is kit's own evidence, and the banner names it: "kit writes only
  its own audit log (.kit-audit.jsonl and ~/.kit/audit-anchor.*)". Found in kit-research
  `tails-amnesia-and-naming-limits-vs-kit`.
