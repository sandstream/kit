### Added

- **`agent hooks disabled` row in `kit check`.** Fails (high) when a settings file turns every agent hook off, so kit's gates are wired but never run: Claude Code's `"disableAllHooks": true` in user (`~/.claude` or `$CLAUDE_CONFIG_DIR`), project, local or managed settings, and Gemini CLI's `"hooksConfig": { "enabled": false }` where kit's Gemini gate is wired. The highest-precedence file decides; the row names the file and leaves the fix (remove the key) to a person.
