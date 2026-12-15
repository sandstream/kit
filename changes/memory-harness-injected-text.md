### Fixed

- `kit memory index` no longer stores text that Cline, OpenCode and Gemini CLI add to user-role messages as the person's own words: Cline's `<environment_details>` block, OpenCode's `synthetic` text parts (file contents, tool notices, compaction follow-ups) and the session-context turn Gemini CLI opens every chat with and keeps in a saved checkpoint. The session pickup showed them as `you: …`. Rows already in a store stay there; this changes what is indexed from now on. Claude Code and Codex already had the same rule.
