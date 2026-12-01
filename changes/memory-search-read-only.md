### Fixed

- **`kit memory search`, `stats`, `threads` and `resume` now work in an agent sandbox.** They opened `~/.kit/memory.db` read-write, so a sandboxed agent (Claude Code, T3 Code, Codex) that may read `~/.kit` but not write it got `unable to open database file`. The prompt hook still told the agent to run `kit memory search` on every prompt. The commands now open the store read-write when they can, and otherwise read an existing store read-only. A read-only search is not added to the query log. A store that is broken, not merely unwritable, still fails.
