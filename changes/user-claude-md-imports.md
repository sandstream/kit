### Fixed

- `kit agent-audit` reads the files `~/.claude/CLAUDE.md` imports with `@path` inside `~/.claude`, which Claude Code loads into every session. A planted line was reported in `CLAUDE.md` and missed in the file it imports, such as the `@RTK.md` a setup prompt adds (kit-research `100x-engineer-skill-vs-kit`).
