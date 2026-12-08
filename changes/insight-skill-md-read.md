### Fixed

- **`kit insight unused` counts a Claude Code read of a skill's `SKILL.md` as use.** Claude Code
  often loads a skill by reading `<skill-dir>/SKILL.md` with the `Read` tool instead of a `Skill`
  call, so such skills showed as unknown. A `Read` in a `claude-code` session whose path ends in the
  skill's directory and `SKILL.md` now counts. Codex rows and shell reads stay unknown. The text
  output and the `--json` `evidence` field show the count per kind (Skill call or SKILL.md read).
  Found in the kit-research note `poteto-pyramid-consumer-prose-vs-kit`.
