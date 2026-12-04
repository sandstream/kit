### Added

- **`gate-bash` treats a clone or copy into a skills folder as a skill install.** `git clone <url>
  ~/.claude/skills/x`, `cp -r`, `mv` and `rsync` into a skills folder passed with exit 0, while
  `npx skills add` was triaged. Each now needs a fresh `kit triage skill <source>` receipt; a local
  source must still hold the files that were triaged. The folders are the ones kit already names
  for Claude Code, Codex (`~/.agents/skills`, `$CODEX_HOME/skills`), Cursor, OpenCode, Gemini CLI,
  GitHub Copilot and Grok, at any depth, compared by realpath. A destination or source that cannot
  be resolved is refused (fail-closed). Found by kit-research `open-items-2026-11-25` (#2) and
  `claude-red-vs-kit` (decision-sweep-2026-12-04 item 1.3).
