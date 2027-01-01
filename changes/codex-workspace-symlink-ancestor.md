### Fixed

- **Resolve symlinked ancestors for non-existent Codex `writable_roots`.** `classifyWritableRoot`
  previously fell back to unresolved `path.resolve` when a configured root did not exist on disk,
  which misclassified paths like `~/.ssh` under symlinked parents (such as `/var` to `/private/var`
  on macOS) as `low` instead of `medium` and broke the nightly macOS suite.
