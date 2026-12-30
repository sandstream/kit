### Changed

- `machineFindingsToSync` now groups user-level skill findings by skill package and kind across harness folders (`~/.claude/skills`, `~/.agents/skills`, `~/.cursor/skills`, `$CODEX_HOME/skills`, and similar), reducing duplicate pending actions when the same skill appears in multiple files or harnesses.
