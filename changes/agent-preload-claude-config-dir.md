### Fixed

- **The preload and endpoint checks read the user settings from `$CLAUDE_CONFIG_DIR` when it is set.**
  Claude Code moves its folder to `$CLAUDE_CONFIG_DIR`, but `src/agent-preload.ts` always read
  `~/.claude/settings.json`, so a `NODE_OPTIONS`, `LD_PRELOAD` or endpoint override in the moved
  settings file was not reported, and an unused `~/.claude` file could be. The row now names
  `$CLAUDE_CONFIG_DIR/settings.json`; with the variable unset or blank, it reads `~/.claude` as before.
