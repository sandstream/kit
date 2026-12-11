### Fixed

- `src/triage-sandbox.ts` now rejects extracted `package.json` `"version"` fields containing path traversal (`..`), path separators (`/` or `\`), or NUL bytes as a `critical` finding (`manifest version path traversal`), guarding against manifest-version store-escape vectors such as pnpm `GHSA-jg5c-8mvg-5wph`.
