### Added

- **`kit insight commands` shows which kit commands each agent ran.** It reads the local memory index
  for Claude Code and Codex, and names the commands that `CLAUDE.md` or `AGENTS.md` asks for and the
  agent never ran. Other agents show as unknown. Calls made by hooks are not counted, and nothing is
  sent anywhere.
