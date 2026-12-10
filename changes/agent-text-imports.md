### Fixed

- **`kit agent-text` follows `@path` imports.** A `CLAUDE.md` of `@AGENTS.md` made Claude Code read `AGENTS.md` too, but the inventory credited Claude Code with `CLAUDE.md` alone (11 B instead of 41 B on a two-file fixture). Imports are now followed for the harnesses that expand them: Claude Code (four hops) and Gemini CLI in `GEMINI.md` (five). Each imported file is credited once per harness, and an import that resolves outside the project is not followed. The resolver is `src/utils/instruction-imports.ts`, so `kit agent-config` can use it too.
