### Fixed

- **`gate-bash` refuses a push with no refspec, or with `HEAD`, when it updates `main` or
  `master`.** `git push origin main` was refused, but on a checkout of `main` a bare `git push`,
  `git push origin` and `git push origin HEAD` exited 0 and pushed to the same branch. The gate
  now reads the current branch from `.git/HEAD` under the directory it runs in (following a
  worktree's `.git` file, without running git), plus `push.default`, `branch.<name>.merge` and
  `remote.<name>.push`, and refuses the push the same way. A bare push on a feature branch stays
  allowed. A repository whose branch cannot be read, or a `cd` the gate cannot resolve, refuses it
  (fail-closed). Found by the kit-research note `ub-mode-vs-kit`.
