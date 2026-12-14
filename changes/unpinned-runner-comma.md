### Fixed

- `kit triage skill` no longer reads a word that ends in a comma after `npx` as an unpinned package (`npm's npx cache, which …`), and a backtick ends the package it names (`` `npx @acme/tool` `` reports `@acme/tool`). On one skill pack, 17 of 72 warnings were that prose (kit-research `100x-engineer-skill-vs-kit`).
