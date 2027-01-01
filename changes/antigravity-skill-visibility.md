### Fixed

- **Antigravity skill visibility in `kit check` and `checkSkills` (#1532).** `kit check` now warns
  when skills installed in Claude Code (`~/.claude/skills/` or `.claude/skills/`) are invisible to
  Antigravity (`~/.agents/skills/`, `.agents/skills/`, `~/.gemini/config/skills/`,
  `~/.gemini/antigravity/skills/`), and `checkSkills` now searches both Claude Code and Antigravity
  skill directories.
