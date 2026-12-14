### Added

- **`kit standards` runs biome in a project that uses biome, instead of reporting eslint missing.**
  kit ran eslint in every TypeScript project. In a project with a `biome.json` and no eslint config
  the row read `eslint not installed`, a setup gap that `--enforce` failed, and biome never ran.
  The per-language gate now runs what the project configures: `biome check --reporter=json`
  (lint and formatting, each error and warning by file, line and rule) when `biome.json`,
  `biome.jsonc` or `@biomejs/biome` in `package.json` is present, and eslint when an eslint config
  is present or biome is not. Both configured, both run. biome is resolved from the project's
  `node_modules/.bin`, mise or PATH and never installed or downloaded; `biome = false` under
  `[standards.typescript]` switches it off (`src/standards-biome.ts`). Found by the kit-research
  note `review-loop-scope-creep-vs-kit` (follow-up 2026-12-14, O2).
