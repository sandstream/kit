### Added

- **`kit triage prompt` lists what a pasted setup prompt asks the agent to do.** Per line: package
  installs and runs (npm, pnpm, yarn, bun, pip, pipx, uv, gem, cargo, go, brew, winget, `npx`/`uvx`,
  `curl | sh`), with unpinned specs such as `@latest` marked; hook registrations (a `settings.json`
  hook event with its command, an order to register a hook with the command that does it, `claude
  hooks`); plugin, skill and MCP installs (`claude plugin install`, a marketplace from a local clone,
  `mcp add`, `gemini extensions install`); and writes to user-level agent files (`~/.claude/CLAUDE.md`,
  `~/.claude/settings.json`, `~/.codex/AGENTS.md`, `~/.codex/config.toml`, `~/.gemini/GEMINI.md`,
  `~/.cursor/…`). Each names the `kit triage` step before it, or `kit agent-audit` after it. These
  are facts: they change neither the verdict nor the exit code, and an ask a finding or the
  repository list already names is not listed again. `kit triage prompt --json` prints the whole
  triage, asks included. Found by kit-research `100x-engineer-skill-vs-kit`: the pack's recommended
  setup prompt installed a package at `@latest`, added a plugin from a local clone, registered a
  hook that sees every shell command and wrote `~/.claude/CLAUDE.md`, and `triage prompt` named
  only two URLs.
