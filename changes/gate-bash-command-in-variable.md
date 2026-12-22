### Fixed

- **`kit gate-bash` reads a command that stands in a variable, and refuses one it cannot read.**
  `X="git push --force"; $X`, `F=--force; git push $F` and `t(){ "$@"; }; t git push --force`
  passed. Values the command itself sets are now written in and go through every check. Where the
  value comes from elsewhere, a typed command kit cannot read is refused: `eval "$X"`,
  `bash -c "$X"`, `eval "$(cat x)"`, `echo "$X" | sh`, `$CMD a`. A path that names its program
  (`"$HOME/bin/x"`), `$PYTHON x.py`, `eval "$(ssh-agent -s)"` and `sh "$F"` still pass.
