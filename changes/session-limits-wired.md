### Fixed

- **A session limit in `.kit.toml` is held without an extra flag.** `max_consecutive_denies`,
  `max_repeated_calls`, `max_session_minutes` and `max_tool_calls_per_session` did nothing unless
  `kit agent-config --limits-gate` had also been run, and kit did not say so. A plain `kit agent-config`
  now wires the gate on every tool when one of them is set.
- **A reached limit says how to go on.** Every later call in that session is refused, reads included, and
  the message now says that a person can start a new session or change the limit.
