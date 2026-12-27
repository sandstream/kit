### Changed

- Completed Phase 2c of the modules plan: moved the remaining 18 non-memory production callers onto `src/memory/module.ts` and added `src/memory/module-boundary.test.ts` to prevent new direct imports into `src/memory/*` internals (`src/display-text.ts` stays explicitly allowlisted on `src/memory/injection.ts` to keep `gate-run.js` off `smol-toml` and SQLite).
