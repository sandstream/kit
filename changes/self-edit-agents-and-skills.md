### Added

- **`gate-self-edit` refuses agent writes into subagent and skill folders.** `src/gate-self-edit-launch.ts`
  now refuses Write/Edit/MultiEdit and shell redirects or commands into `.claude/agents`,
  `.codex/agents`, `.claude/skills`, `.agents/skills` and `.codex/skills`, at project and user level,
  matching its protection of `.mcp.json` and `.claude/hooks/`.
