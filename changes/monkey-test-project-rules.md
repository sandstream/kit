### Added

- **`kit monkey-test` checks a project's own rules after every page and every step of the money flow.**
  `.kit/monkey-test/rules.json` names an element and the text it must have or must not have. Each rule
  carries a planted fault that it has to notice, and a rule that never found its element fails the run
  (`src/monkey-test-rules.ts`, `docs/MONKEY_TEST.md`). A rule across two elements is not possible yet.

### Fixed

- **The money flow of `kit monkey-test` could not pass.** The generated Playwright spec called a helper
  that was not copied into it, so every project with payments failed with `validateMoneyFlowFields is not
  defined`. Run `kit monkey-test init --force` to refresh the spec.
