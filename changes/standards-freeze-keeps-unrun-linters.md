### Fixed

- **`kit standards freeze` keeps the frozen keys of a specific linter that did not run.** A linter that is not installed (or failed without output) produced no evidence, yet the freeze replaced `standards.specific/<lang>` with only the keys of linters that ran: on a machine without ESLint it dropped all 144 `specific/typescript` entries of kit's own baseline as if they were stale. The freeze now keeps each such linter's `<lang>/<tool id>:…` entries unchanged and prints a line naming it (`src/standards-specific-freeze.ts`).
