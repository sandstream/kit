### Added

- **Linter/typechecker config weakening check in `kit standards`.** Inspects `git diff HEAD` on canonical linter and compiler configs (`eslint.config.*`, `.eslintrc*`, `.oxlintrc.json`, `biome.json`, `tsconfig*.json`, `ruff.toml`, `pyproject.toml`, `clippy.toml`, `.golangci.yml`) and flags rules turned off, TypeScript strictness flags lowered/removed, ignore lists expanded, or complexity/line thresholds relaxed.
