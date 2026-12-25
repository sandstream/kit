### Added

- **`kit audit session` lists what kit's gates recorded for one session and each agent in it**, to set
  beside the agent's own summary: refusals, questions to a person, `git push` calls let through and hosts
  reached under a signed scope. A refusal now names the subagent when the harness does (Claude Code), and
  a push that passes gets an audit row. Other commands that passed are not recorded, and it says so
  (`src/audit-session.ts`).
