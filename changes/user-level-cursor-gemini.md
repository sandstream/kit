### Added

- `kit agent-audit` reads Gemini CLI's global `~/.gemini/GEMINI.md`, and the files it imports with `@path` inside `~/.gemini`, with `kit triage instructions`' rules, as it reads `~/.claude/CLAUDE.md`; they join the user-level baseline. It also reads Cursor's user-level `~/.cursor/hooks.json` for malware-shaped hook commands and hook scripts, as it reads `~/.claude/settings.json` and Codex's `hooks.json`. Findings are warnings or rows to read; nothing new blocks.
