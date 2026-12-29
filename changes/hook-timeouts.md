### Changed

- Claude Code `PreToolUse` gate hooks written by `kit agent-config` now include an explicit `timeout: 120` (seconds, matching the Cursor/Grok Build timeout from #1839), alongside `onFailure: "block"`. Existing hooks without a `timeout` receive it on refresh; user-set timeouts are preserved.
