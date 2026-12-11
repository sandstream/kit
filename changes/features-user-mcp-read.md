### Fixed

- **`docs/FEATURES.md` no longer says no kit surface reads the user-level MCP configs.** `kit agent-audit` has read every server in `~/.claude.json` and `$CODEX_HOME/config.toml` `[mcp_servers]` since #1342; footnote 3 still listed both under "agent files kit does not read". `src/docs-agent-audit-files.test.ts` now ties the sentence to `userMcpRows` and `unreadUserMcpConfigs`.
