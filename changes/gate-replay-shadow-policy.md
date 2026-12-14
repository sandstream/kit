### Added

- **Shadow-mode gate replay (`kit security`).** Replay historical Bash commands from `.kit-audit.jsonl` or agent hook transcripts through `decideBashGate` without executing them, reporting baseline vs candidate allow/block diffs (e.g. testing `untriaged_scripts = "deny"` or candidate deny patterns before enforcing).
