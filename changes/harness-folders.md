### Added

- **kit reads other harnesses' skill and rule folders, project `.claude/rules` and nested
  `.claude/` directories.** From the harness table: `agent-audit`, the skill posture and
  `sbom --agent` read `.cursor/skills`, `.opencode/skills`, `.gemini/skills`, `.github/skills` and
  `.grok/skills` (and their user-level folders), where a skill was absent with no word said
  (kit-research `unslop-anything-vs-kit`, `ub-mode-vs-kit`). `agent-audit` reads project
  `.claude/rules` and Cursor's `.mdc` rules (`pstack-vs-kit`), and each nested project's
  `.claude/` skills, commands, subagents, rules and settings hooks
  (`anthropics-claude-quickstarts-vs-kit`). `triage instructions` and `agent-audit` read
  `.clinerules/`, `.windsurf/rules`, `.roo/rules`, `.kiro/steering`, `.github/instructions` and
  `.github/prompts` (`safe-anything-vs-kit`). On safe-anything's agent fixture, files with at least
  one kit row went from 7 to 11 of 19 and instruction findings from 15 to 21.
