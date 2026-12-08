### Fixed

- **`gate-bash` allows a push dry run with `--force`.** `git push --dry-run --force` (or `-n`,
  `-nf`, `--force-with-lease`, `+refspec`) sends nothing to the remote, so it is no longer refused
  as a force push. The exemption fails closed: only the exact `--dry-run` or a short cluster with
  `n` counts, and the force push stays refused when `--dry-run` sits inside another argument, an
  option value (`-o --dry-run`), after `--`, or in a later chained command; when any prefix of
  `--no-dry-run` appears; under a wrapper (`xargs`, `sudo`, `env`, `sh -c`); when the segment holds
  quoting, escapes, expansion, globs or braces; or when the command redefines `git` (a function,
  `alias`, `hash`, `PATH=` or `GIT_*=`).
