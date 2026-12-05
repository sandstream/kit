### Added

- **`kit check` notices kit's own block going missing from a rules file it wrote.** The new row
  `agent block liveness` reads each file `kit agent-config` would write (`CLAUDE.md`, `AGENTS.md`,
  `GEMINI.md`, `.cursorrules`, `.clinerules`, `.github/copilot-instructions.md`,
  `.augment-guidelines`, detected the same way) and warns (low) when the managed block is missing
  or no longer matches `KIT_INSTRUCTION`, naming each file and `kit agent-config` as the fix.
  Deleting the block from 2 of 6 files and committing used to leave every `kit check` row passing.
  It skips where no rules file holds the block, and never fails. Found by kit-research
  `agents-md-ignored-relevance-vs-kit` (G1).
