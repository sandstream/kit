### Added

- **`kit agent-config --user --broker-gate` writes `gate-egress` into Claude Code's
  `~/.claude/settings.json`, as it already did for Codex's user config.** The entry uses the
  project's matcher (`Bash|PowerShell|WebFetch`) and fails closed (`onFailure: "block"`). It stays
  opt-in: `--user` alone does not add it, because a user-level egress gate runs in every project
  and denies every network target it reads where no signed `[scope].egress` is verified. No
  `gate-fs` is written at user level. A later `--user` run refreshes kit's `gate-egress` already in
  the file, command and matcher. `enforcement gate liveness` names `kit agent-config --user` (or
  `--user --broker-gate`) for a stale matcher in the user file instead of the project command, which
  does not touch that file; it counts Codex's user-level `gate-egress` for a Codex project that has
  none of its own; and `kit doctor`'s `agent egress exposure` counts the gates in the user file.
