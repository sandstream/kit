# Codex CLI — kit integration

Codex runs command hooks. `kit agent-config` writes kit's install gate to `.codex/config.toml`;
review and trust it with `/hooks` in Codex, or Codex skips it. The three options below run the
security check, with or without that gate.

## 1. Project AGENTS.md (recommended)

Codex reads `AGENTS.md` from project root. Add a block instructing the
agent to run `kit check` after any edit batch:

```markdown
## Security gate

After any sequence of file edits, run:

    kit check --category security

If it reports `fail`, halt and surface findings before continuing.
Available via the `kit` MCP server registered in `~/.codex/config.toml`.
```

## 2. Pre-commit (catches all providers — Claude, Codex, Cursor, Cline, ...)

`.kit.toml`:

```toml
[hooks]
pre-commit = ["kit check --category security"]
```

Any agent that calls `git commit` triggers the check.

## 3. MCP

Register kit's MCP server:

```bash
codex mcp add kit -- npx sandstream-kit mcp
```

Then the agent can call `kit_check`, `kit_fix`, etc. by tool name
without the user typing slash commands.
