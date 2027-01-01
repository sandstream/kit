### Added

- **Company shared proof folder (`kit proof publish` and `kit proof overview`).** Adds offline,
  zero-network export of sanitized, Ed25519-signed PR receipts and gate-fire proof summaries to a
  company-owned folder (`--dir <folder>` or `KIT_PROOF_DIR`), refusing secrets, one-time probe
  codes, and arbitrary command text. `kit proof overview` reads the folder offline against
  `~/.kit/proof-trusted-keys.json` (or `--key`) and lists computers, projects, last proof, receipt status, and
  gaps—explicitly flagging missing, stale, or unverifiable receipts rather than reporting them fine.
