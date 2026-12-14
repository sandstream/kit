### Added

- **`kit standards` reads how strict the project's type checking is.** tsc and mypy run at the
  strictness the project set, so `"strict": false` turned their findings into a pass and no row
  said why. TypeScript and Python projects now get a `type strictness` row in the specific
  dimension (also in `kit review`'s standards stage): it reads `tsconfig.json` `strict`,
  `noImplicitAny` and `strictNullChecks` through `extends` inside the repository (JSONC allowed),
  mypy's `strict` or `disallow_untyped_defs` from the file mypy reads first (`mypy.ini`,
  `.mypy.ini`, `pyproject.toml`, `setup.cfg`), and pyright's `typeCheckingMode`. It passes when
  strict, warns naming the file and setting when not (medium when a setting is turned off, low
  when it is only unset), and never fails, `--enforce` included. `[standards.<lang>] strictness =
  false` turns it off. Found in kit-research `review-loop-scope-creep-vs-kit`.
