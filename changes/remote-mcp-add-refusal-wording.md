### Fixed

- **`gate-bash` no longer tells an agent to give a launch command for a remote MCP server.** It
  refused `claude mcp add --transport http <name> <url>` (and the Codex and Gemini forms) with the
  reason for an add whose launch command it cannot read: "the agent would run this server's launch
  command" and "give the command after `--` so its package can be triaged". A remote server has
  neither, so the agent was sent to do something impossible. It now says `REMOTE MCP SERVER`: the
  server runs on another machine, there is nothing to triage, and a person adds it. The refusal is
  unchanged. `docs/INSTALL_GATE.md` said a remote add passes; it now says it is refused. Found in
  kit-research `linkedin-batch-2026-12-12-vs-kit`.
