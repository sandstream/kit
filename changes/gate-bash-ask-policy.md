### Added

- **Project-configured `[policy].ask_commands` wiring in `kit gate-bash` (ADR-0010).** Allows `.kit.toml` to tighten allowed shell command prefixes to native harness `ask` on Claude Code, Copilot CLI, and Antigravity (downgrading to fail-closed `deny` on headless or unsupported harnesses), while keeping all existing deny rules non-loosenable and logging each ask decision's command SHA-256 hash to `.kit-audit.jsonl`.
