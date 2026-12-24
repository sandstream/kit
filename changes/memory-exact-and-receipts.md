### Added

- **`kit memory search --exact` finds a marker as written**: same case and punctuation, never inside a
  longer word, with every match counted (those past `--limit` and in quarantine included). The index
  matches prefixes and splits on punctuation, so it finds more than the marker (`src/memory/exact.ts`).
- **Recall receipts.** Each memory search, MCP recall and session-start brief leaves one local line: the
  messages shown (uuid and content hash, never text), the session, and how many were left out.
  `kit memory receipts [<uuid>]` answers which sessions a message was shown to. Best effort, about 2 MB
  kept, outside sync and backup (`src/memory/recall-receipts.ts`).

### Changed

- **The session-start brief says how much it shows**, for example `Shown: 6 of 412 messages, 3 of 9
  decisions (1840 characters).` A cut list used to be silent.

### Fixed

- **The Codex activation steps print the folder `CODEX_HOME` names**, not only the variable, so you see
  which `config.toml` kit reads (`src/codex-hook-trust.ts`).
