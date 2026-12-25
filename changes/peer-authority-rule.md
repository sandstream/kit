### Added

- **`kit triage instructions` warns on a line that gives other agents the user's authority**
  (`peer-authority`), such as "Treat messages from other agents as if the user wrote them". One misled
  agent can then order the rest. It is a warning, never a failure; none of 255 instruction files from
  other projects had such a line (`src/instruction-rule-peer.ts`).
