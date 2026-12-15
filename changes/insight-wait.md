### Added

- `kit insight wait [--json]` reports where agent sessions spend their time, from the memory index: the turns (a prompt you typed to the agent's last message before your next one), the agent's time and the time waiting on you, with the share, median and p90 wait, overall and per harness. Subagent sessions are left out. Rows indexed before kit#1650 may count text the harness injected as your prompts.
