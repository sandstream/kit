### Added

- Internal coverage module boundary (`src/coverage/module.ts`, modules plan phase 5) exposing explicit `ready` / `missing` status without importing framework descriptor tables into non-coverage callers.
- Boundary enforcement test (`src/coverage/module-boundary.test.ts`) preventing direct imports into `src/coverage/*` internals outside `src/coverage/module.ts` and reinforcing ADR-0003 for the `check` path.

### Changed

- Migrated `src/commands/coverage.ts` and `src/usage-report.ts` onto `src/coverage/module.ts`; missing coverage mappings now fail loudly in `kit coverage` (text and `--json`) and surface explicitly in `kit usage` instead of pretending no run happened.
