### Fixed

- `kit memory index` now stores Amazon Q Developer CLI conversations. The parser looked for `content` as a string, but the CLI persists serde's externally tagged enums (`content: { Prompt: { prompt } }`, `{ Response: { content } }`), so no prompt and no reply was ever stored. It now reads the typed prompt (`Prompt`, or the prompt of `CancelledToolUses`) as role user and the reply of `Response` or `ToolUse` as role assistant, also in the older `[user, assistant]` tuple entries. Context files, environment state and tool results stay out, since the harness writes them, not the person.
