### Changed

- Moved 14 non-memory callers for injection/text safety, recall framing, and project identity onto `src/memory/module.ts` instead of internal `src/memory/*` modules (modules plan phase 2b). `src/display-text.ts` stays on `src/memory/injection.ts` to keep `gate-run.js` off `smol-toml` and SQLite.
