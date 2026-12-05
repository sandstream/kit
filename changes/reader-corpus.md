### Added

- **One golden corpus that every kit reader runs.** `fixtures/reader-corpus` places each
  fetch-and-run and MCP shape where each reader looks (a `gate-bash` command, a Claude Code hook,
  a `CLAUDE.md` line, a memory entry, `.mcp.json`, Gemini CLI's settings and Codex's
  `config.toml`), and its `EXPECTED` lists every finding as `file:line reader rule`, expected
  negatives included. `src/reader-corpus.test.ts` fails on a missing or extra finding and on a shape
  the readers disagree on without a declared reason. It records today's five disagreements (kit-research
  `safe-anything-vs-kit`): `curl … | sudo -E bash -` and `bash -c "$(curl …)"` are refused by
  `gate-bash` and silent in a hook; `wget … | python3`, `irm … | iex` and a saved download run next
  are silent in `CLAUDE.md` and memory; and two MCP gaps (`ws://`, Gemini's `httpUrl`) are declared
  until they are fixed.
