### Added

- **`kit prove-fix` command.** Deterministically proves a bug fix by running added or modified regression tests on `HEAD` (must pass) and against a temporary detached worktree at `--base` (must fail), without mutating the working tree.
