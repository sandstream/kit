### Added

- `gate-bash` (`src/install-gate-mcp-add.ts`) now refuses remote MCP server registration commands (`claude mcp add --transport http|sse`, `codex mcp add --url`, `gemini mcp add --transport http`, and `claude mcp add-json` with a `url`) fail-closed, matching `gate-env`'s refusal of `.mcp.json` server additions.
