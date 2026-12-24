### Changed

- The `kit_run` MCP tool's description says what it returns, that policy can refuse a command, and what `inject` does. The `triage` skill's description names the kinds of target it reads and when to use it.

### Fixed

- The `kit_review` MCP tool said it runs four gates. It runs five: `skill` is now named and can be chosen in `stages`.
- `examples/agent-hooks/codex/AGENTS.md` said Codex has no hooks, named the wrong MCP config file and showed a `codex mcp add` command with options kit does not know. It now shows `codex mcp add kit -- npx sandstream-kit mcp`.
