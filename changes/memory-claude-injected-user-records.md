### Fixed

- `kit memory index` no longer stores text Claude Code injects as user-role records (messages from other agent sessions, environment notices, hook feedback, background-task notifications and the summary that continues a compacted conversation) as the person's own words. The session pickup showed them as `you: …`, so another agent's request could read as something the person said. Rows already in a store stay there; this changes what is indexed from now on. Codex already had the same rule.
