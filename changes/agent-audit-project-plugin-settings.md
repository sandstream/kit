### Added

- **`kit agent-audit` reports the plugins a repository's committed Claude Code settings turn on.** A marketplace added under `extraKnownMarketplaces` and a plugin set to `true` under `enabledPlugins` in the shared `.claude/settings.json` (and a nested project's) give a warning that names each one and its source, since they apply to everyone who opens the repository. A plugin enabled from a marketplace the same file adds is the strongest form and a medium warning; the personal `.claude/settings.local.json` is not read, and neither are other harnesses' project plugin settings. Before, a repository that shipped such a file passed with "no issues".
- **Grok Build in the rule ledger's "not covered" list**, since kit does not read its config.
