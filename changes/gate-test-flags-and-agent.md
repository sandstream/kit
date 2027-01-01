### Fixed

- `kit gate-test fire <code> --json` is refused by `gate-bash` like the command without the flag. It ran before, and reported a working gate as one that did not fire.
- `kit gate-test` names the right agent when both `CODEX_HOME` and `CLAUDE_CONFIG_DIR` are set. A Claude Code session was recorded as Codex.
