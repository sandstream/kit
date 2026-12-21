### Fixed

- `kit gate-bash` reads the command a `find` action runs. `find … -exec`, `-execdir`, `-ok` and `-okdir` run the words up to `;` (or `{} +`), so `find . -maxdepth 0 -exec git push --force origin main \;` and `find . -exec gh auth token \;` passed with exit 0. Each carried command is now gated as if typed on its own, also behind wrappers, `sh -c`, `$(…)` and a nested `find`; `find . -exec ls {} \;` still passes.
