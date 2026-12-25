### Added

- **A session starts by naming each protection that got weaker since the last one** in that checkout: a
  gate or rule no longer in force, an entry gone from a protected list, a host added to the signed scope,
  a raised limit, or Codex or Claude Code running without approvals. It says what changed, not why, and
  says it once. It comes from kit's memory hook in Claude Code and Codex; other harnesses do not show it
  (`src/protection-drift.ts`).
