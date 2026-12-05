### Fixed

- **ADR-0012's "What kit does not enforce" names a merge through an MCP tool.** A GitHub MCP
  server's `mcp__github__merge_pull_request` passes `gate-bash` (exit 0, measured on `main` with a
  Claude Code and a Codex payload), and no PreToolUse matcher kit writes selects it, while
  `gh pr merge` and the merge endpoint are refused. The list did not say so. Whether kit gates
  forge-write MCP tools stays the owner's decision, and the ADR stays proposed. Found by
  kit-research `pogon-vs-kit`.
