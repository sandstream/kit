### Added

- **The agent context budget now pins the text kit's memory hooks inject.** `src/agent-context-budget.test.ts`
  renders the SessionStart recovery and the reminder before every prompt from a fixed fixture and requires
  their sizes (1,137 and 266 characters) to equal `src/agent-context-budget.json`, as it already did for the
  CLAUDE.md block, the MCP tool list and the session-start line. A wording change to either hook now shows up
  in that file's diff. The statusline, pull note and services lines the SessionStart hook adds around the
  recovery are not measured, because they depend on the machine. Found in kit-research
  `freehand-bitter-lesson-harness-vs-kit`.
