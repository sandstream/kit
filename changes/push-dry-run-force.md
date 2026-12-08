### Fixed

- **`gate-bash` allows a push dry run with `--force`.** `git push --dry-run --force` (or `-n`,
  `-nf`, `--force-with-lease`, `+refspec`) sends nothing to the remote, so it is no longer refused
  as a force push. The flag must be the push's own option: `--dry-run` inside another argument, an
  option value (`-o --dry-run`), after `--`, in a later chained command, undone by a later
  `--no-dry-run`, or next to a shell expansion (`$x`, `$(...)`, backticks) still leaves the force
  push refused.
