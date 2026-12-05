### Added

- **`kit agent-audit` and `kit check` read the MCP servers in `~/.claude.json` and Codex's
  `config.toml`.** `claude mcp add` writes user scope to `~/.claude.json` `mcpServers` and local
  scope to `projects["<path>"].mcpServers`; `codex mcp add` writes `[mcp_servers]` in the Codex home
  (`$CODEX_HOME`). No kit surface read them, so an `npx -y` server there gave "no issues in 0 agent
  config(s)" (kit-research `safe-anything-vs-kit`). Each server now goes through the project
  audit's rules: unpinned runner, repository code at start, inline or malware-shaped command,
  cleartext `http://`, and plaintext secrets, which are named by kind and server and never by any
  part of the value. A config that cannot be read or parsed is named instead of passing.
