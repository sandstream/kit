### Fixed

- **`gate-bash` allows a push dry run with `--force`.** `git push --dry-run --force` (or `-n`,
  `-nf`, `--force-with-lease`, `+refspec`) sends nothing to the remote, so it is no longer refused
  as a force push. The exemption fails closed: the whole command must be one plain `git push`
  (no `;`, `&&`, `||`, pipe, `&`, newline, subshell, redirection, comment, quoting, escape,
  expansion, glob or brace), the flag must be the exact `--dry-run` or a short cluster with `n`
  before the first positional and before `--` or `--end-of-options`, no option may be a prefix of
  `--no-dry-run`, and the command may not redefine `git` (a function, `alias`, `hash`, `PATH=` or
  `GIT_*=`). Compound commands lose the exemption on purpose and are judged as before.
