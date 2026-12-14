### Added

- **Optional `oxlint` specific gate in `kit standards`.** Automatically runs `oxlint --format json .` for TypeScript/JavaScript repositories that configure `.oxlintrc.json` / `oxlint.json`, depend on `oxlint`, or set `[standards.typescript] oxlint = true` (and can be opted out via `oxlint = false`).
