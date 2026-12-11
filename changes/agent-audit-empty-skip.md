### Fixed

- `kit agent-audit` now reports `skip` instead of `pass` when a repository contains `0` agent configs, `0` git hooks, and `0` command/agent/skill/plugin files, preventing a false-green pass row when nothing was scanned.
