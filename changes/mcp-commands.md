### Fixed

- **`gate-mcp` judges a shell command sent through an MCP tool as `gate-bash` does.** An agent could run
  `git push --force` through an MCP server that runs commands, or type it into another terminal through
  Agentic Crafting Table, and kit let it pass. Every rule of the shell gate now reads those commands.
  Merging a pull request, approving a deployment and arming an automatic one through that app are
  refused too: they are the person's decision.
