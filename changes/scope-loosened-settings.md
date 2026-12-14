### Added

- **`kit scope` reports a branch that loosens a check setting.** An agent can answer a red check by
  switching it off; growth does not see that (a strict flag turned off and a duplication limit
  raised moved a fixture from 7.4× to 7.6×). `kit scope` now compares, at the merge-base and the
  head, `tsconfig.json` `strict`/`noImplicitAny`/`strictNullChecks` (through `extends`; the root
  file and every changed `tsconfig*.json`), mypy `strict`/`disallow_untyped_defs`, pyright
  `typeCheckingMode`, and `.kit.toml`: a `[standards.general]` limit raised or removed against
  kit's default, a `[review]` limit raised or removed, `[standards] enforce` or a `[review]`
  `flag_*` switch turned off. Each is printed as `Loosened? <file>: <setting> <before> → <after>`
  (`--json`: `loosened`). Report only unless `[review] flag_loosened = true`, which exits 1; the
  switch also counts as on when the branch itself removed or turned it off. Found in kit-research
  `review-loop-scope-creep-vs-kit` (Innovation).
