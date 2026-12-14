### Added

- **Per-client approval registry for remote `kit mcp` (`src/mcp-client-approval.ts`).** Adds fail-closed remote MCP client approval/revocation (`~/.kit/mcp-clients.json`, `0o600`) with optional per-client tool scoping via `kit mcp clients`, `kit mcp approve-client <id>`, and `kit mcp revoke-client <id>`.
