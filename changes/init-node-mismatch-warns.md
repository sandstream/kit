### Changed

- **`kit init` warns on a Node version mismatch and stops only on a Node security problem.** A
  Node that does not satisfy the project's `engines.node`, `.nvmrc`, `.node-version`,
  `.tool-versions` or Volta pin used to stop init with `node: installed X does not satisfy N`
  (12 of 197 repos in the 2026-12-04 sweep). It is now a warning: init goes on and writes no
  `cli-lock.json`, as `kit fix` does. init stops only when `kit check`'s `runtime: node` row
  fails: an end-of-life major, or a newer patch of the installed line that is a security
  release, read from the release-data cache only (no network call). Without cached data the row
  is `unverified`, and init prints it and goes on.
