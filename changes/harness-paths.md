### Changed

- **One table of which files each agent harness reads, used by every kit reader.**
  `src/utils/harness-paths.ts` maps Claude Code, Codex, Cursor, Grok, Gemini CLI, OpenCode, GitHub
  Copilot, Cline, Windsurf, Roo Code, Kiro, Augment and Factory Droid to their instruction, skill,
  rule, command, subagent, plugin, MCP and hook paths, at project and user level, each with the
  vendor document it comes from or a note that it is unverified. `agent-audit` (project and user),
  `triage instructions`, the skill posture row, `sbom --agent`, the unread-surfaces row and the
  `gate-bash` skill-folder check now derive their lists from it instead of keeping six lists that
  differed. A path a reader does not read yet is listed against that reader and named when present;
  `src/harness-paths-parity.test.ts` fails when a reader misses a path the table says it reads.

### Fixed

- **`.augment-guidelines` and a `.clinerules` file, which `kit agent-config` writes, are scanned as
  instructions.** The instruction scan read 5 of the 7 files kit writes (kit-research
  `agents-md-ignored-relevance-vs-kit`, G3). A test now requires every `AGENT_TARGETS` file to be an
  instruction file. `triage instructions` also reads `SKILL.md` in `.opencode/skills` and
  `.grok/skills`, which no reader opened.
