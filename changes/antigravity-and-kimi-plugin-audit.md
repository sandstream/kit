### Added

- `kit agent-audit` now scans `.antigravity-plugin/` and `.kimi-plugin/` project plugin directories via the single `HARNESS_PATHS` table (`src/utils/harness-paths.ts`), so plugin manifests and bundled install scripts (such as `.antigravity-plugin/install-local.sh`) are audited alongside Claude Code and Codex plugins.
