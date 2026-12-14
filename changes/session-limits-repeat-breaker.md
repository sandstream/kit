### Added

- **Runaway-loop breakers in `kit gate-limits`.** Add opt-in `max_repeated_calls` and `max_consecutive_denies` limits under `[governance.agent]` to stop identical tool-call retry loops and repeated PreToolUse gate denials.
