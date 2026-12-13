### Added

- `kit agent-audit` lists each user-level hook in `~/.claude/settings.json` and Codex's `hooks.json` (harness, event, matcher, and the command on one line with secrets redacted), including hooks with no malware shape, which got no row before. The user-level baseline now covers the hooks in those files, so a hook added or changed since `kit agent-audit --accept-user-surfaces` is reported; other settings in the files are not. On the first run after upgrading, a machine with user-level hooks reports the file as added once.
