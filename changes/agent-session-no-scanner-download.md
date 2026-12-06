### Changed

- **Inside a Claude Code or Codex session, kit no longer downloads a scanner binary on its own.**
  The first `kit check` or `kit review` downloaded and ran bumblebee v0.1.2 (6.7 MB) unless
  `KIT_NO_DOWNLOAD=1` was set. bumblebee is the only scanner kit downloads on demand. In a session
  detected by `CLAUDECODE=1` (Claude Code) or `CODEX_THREAD_ID` (Codex), an uncached scanner is
  now reported as *not installed — download skipped in a … session*: a gap that did not run, never
  a pass, with what a person can do (run `kit check --category security` in their own terminal,
  point `KIT_BUMBLEBEE_BIN` at a binary, or set `KIT_ALLOW_DOWNLOAD=1`). Outside a detected session
  nothing changes, and `KIT_NO_DOWNLOAD=1` still refuses everywhere, over `KIT_ALLOW_DOWNLOAD`.
  Sessions of other harnesses (Cursor, Gemini CLI, Cline, Copilot, Amazon Q, OpenCode, Aider) are
  not detected and keep the download.
