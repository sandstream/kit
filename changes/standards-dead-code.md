### Added

- **`kit standards` reports dead code when knip or vulture is installed.** The per-language gate
  had no row for unused code: a TypeScript fixture whose `names.ts` exports `unusedHelper`, imported
  nowhere, and a Python fixture with an uncalled `unused_helper` both passed with no mention of
  either. knip (TypeScript/JavaScript, `--reporter json`) and vulture (Python, 60% confidence and
  up) are now specific linters next to eslint/tsc and ruff/mypy. kit runs them only when they are
  in the project's `node_modules/.bin`, mise or PATH, and never installs or downloads them. Both
  need a project config to be quiet, so they are optional: a missing tool is a `not checked` skip
  row and their findings warn, and `--enforce` fails on neither. `knip = true` or `vulture = true`
  under `[standards.typescript]` / `[standards.python]` makes the tool required (a missing tool is
  a setup gap, new findings fail `--enforce`); `= false` switches it off
  (`src/standards-dead-code.ts`). Found by the kit-research note `review-loop-scope-creep-vs-kit`
  (follow-up 2026-12-14, O1).
