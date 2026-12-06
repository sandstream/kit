### Changed

- **The trifecta and the agent rule ledger class a wildcard over a path of executables as
  unclassified, not narrow.** `Bash(/tmp/mcp/tools/*)`, `Bash(./bin/**)` and the like run whatever
  file is placed under that path, so kit cannot say which legs they hold; they were labelled
  `[narrow]`, like an exact executable. **Severity change:** a session whose grants held no other
  finding now gets the low `lethal trifecta: unclassified grants` warning instead of a pass, and
  `agent-audit`'s rule list shows the rule as `[unclassified]`. An exact executable with any
  arguments (`Bash(/usr/bin/git:*)`) stays narrow. Found by a kit-research note on a tool that
  mounts each MCP tool as a script in one folder.
