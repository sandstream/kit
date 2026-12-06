### Security

- **`gate-bash` refuses pogon's `mcp__pogon__schedule` when it creates or resumes a schedule.**
  pogon runs a schedule itself after the session ends, optionally as a new task each time, so it is
  the same unattended agent run as T3 Code's `schedule_task`, which kit already refused; it passed
  (exit 0) in Claude Code and Codex. Only the `pogon` server's tool is refused, so a calendar's
  `schedule` tool on another server passes, and `list`, `pause` and `remove` pass. The
  orchestration matcher grows to select it: re-run `kit agent-config`. Claude Code's group is
  rewritten in place; in Codex the earlier block stays trusted and a new one is added beside it,
  which Codex runs once you trust it in `/hooks`. An MCP tool named after an `Object` property
  (`mcp__x__constructor`) is no longer refused by mistake. From kit-research `pogon-vs-kit`.
