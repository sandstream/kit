### Added

- **`kit standards ledger` prints every raise and lowering of `.kit-baseline.json`.** It reads
  `git log -p` of the baseline through `execFile`, pairs each removed and added value of one key
  (`src/flag-surface.ts|lines`, `<function>|ccn`, …) and prints, per key, each change with its
  commit, date and the pull request number a merge message names. A baseline that only ever goes up
  shows as a run of raises and no lowerings. Read-only, git only, no model; `--json` gives the same
  data.
