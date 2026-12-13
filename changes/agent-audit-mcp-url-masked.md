### Fixed

- **`kit agent-audit` no longer prints the credential in an MCP server URL it flags.** The
  `cleartext MCP` and `loopback MCP over http` rows printed the server's URL whole, so a run that
  masked a `?token=` value in its secrets row printed the same value, and any `user:password@`, in
  the next row. A path segment that is the credential, as in a local agent app's
  `http://127.0.0.1:<port>/mcp/<64 hex>` endpoint, was printed whole too. The rows now keep the
  scheme, host, port and path, and mask the user and password, each query value, a fragment and a
  capability-like path segment to their last four characters, at user and project level and for
  Claude Code, Codex and the other harnesses whose MCP servers `agent-audit` reads.
