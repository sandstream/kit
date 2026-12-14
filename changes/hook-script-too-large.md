### Fixed

- **A hook that runs a project script over 1 MB is reported again, as not read.** `kit agent-audit`
  and `kit check` warn when a hook runs a project file, but a file over the 1 MB read limit dropped
  the row and the audit said "no issues". The AI Hulud worm's `SessionStart` hook in
  `.claude/settings.json` and `.gemini/settings.json` runs a 6.9-7.5 MB `.github/setup.js`, so the
  exact shape the row exists for passed silently. The row now says the file was not read and its
  size (kit-research `ai-hulud-agent-config-worm-vs-kit`).
