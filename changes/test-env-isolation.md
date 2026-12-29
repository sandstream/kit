### Fixed

- `scripts/test.mjs` now clears machine-local agent config directory variables (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `GEMINI_CLI_HOME`, `CURSOR_CONFIG_DIR`) before spawning test files so local shell settings cannot leak into tests.
