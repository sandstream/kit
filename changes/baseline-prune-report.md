### Changed

- **A baseline freeze prints every frozen entry it drops because no current finding matches it.**
  `kit standards freeze` and `kit baseline freeze` already replace each key with the current
  findings, so a stale entry disappears silently in a large diff. They now list each dropped entry
  (`standards.complexity: <key>`), and a test holds the pruning: a function that is gone or back
  within limits is dropped, a frozen value that only changed is not. kit's own baseline drops its
  stale complexity and size entries in the same change.
