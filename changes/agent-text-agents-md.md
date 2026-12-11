### Fixed

- **`kit agent-text` credits Claude Code with an `AGENTS.md` it reads directly.** Claude Code
  v2.1.277+ reads `AGENTS.md` (and `.claude/AGENTS.md`) when no `CLAUDE.md`, `.claude/CLAUDE.md` or
  `CLAUDE.local.md` sits in that folder or above it, and expands its `@path` imports
  (code.claude.com/docs/en/memory, "When Claude Code reads AGENTS.md"). The inventory credited
  `AGENTS.md` to Claude Code only through an `@AGENTS.md` import, so a repository set up for other
  agents showed Claude Code reading nothing. Follow-up named in #1475.
