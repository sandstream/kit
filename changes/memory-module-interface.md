### Added

- Internal memory module interface (`src/memory/module.ts`, modules plan phase 2a) exposing explicit `missing` / `unreadable` / `ready` store states, narrow search, stats, tombstone forget, and PAL operations without exposing a raw database handle.
