### Fixed

- **`kit agent-audit`'s summary row says it covers the project only.** With no agent file in the repository it printed "no agent configs, git hooks, or command/agent/skill/plugin files found" and then, in the same report, findings from `~/.claude.json` and `~/.codex/config.toml` (measured on a home that a model gateway had wired, kit-research `magpie-vs-kit`). The row now ends "in this project (user-level files have rows of their own)", and its pass form says the same.
