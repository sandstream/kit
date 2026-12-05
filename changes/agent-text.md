### Added

- **`kit agent-text [--json]` lists the agent-facing text a repository puts in front of each
  harness.** Every instructions, rules, skill, command, subagent and prompt file that Claude Code,
  Codex, OpenCode, Cursor, GitHub Copilot, Gemini CLI, Cline, Augment, Windsurf, Roo Code, Kiro,
  Factory Droid, Kilo Code or Aider loads, with its bytes, which harnesses read it, and the bytes it
  shares with the other files: lines of 20 or more bytes found elsewhere, the bytes repeated after
  the first copy, and the same per harness over only the files that harness reads. Byte-identical
  files are grouped. No model: what the text claims is for a reader to judge. Decision sweep item
  2.6, from kit-research `prose-ablation-prompt-vs-kit-rig`.
