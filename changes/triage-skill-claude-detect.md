### Fixed

- **`kit check` no longer writes a Claude Code skill on a machine without Claude Code.** Auto-install
  goes through the triage gate, and triage copied kit's skill into `~/.claude/skills/triage` (14
  files) even when `~/.claude` did not exist. kit now writes there only when `~/.claude` already
  exists. Otherwise script-based triage reports "skipped: Claude Code not detected" and does not
  pass, so the scanner is not installed and `kit check` says why. Found in kit-research
  `tails-amnesia-and-naming-limits-vs-kit`.
