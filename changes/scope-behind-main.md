### Added

- **`kit scope` reports how far the branch is behind main.** A `Behind main: N commits` line (and `behind: { ref, commits }` in `--json`) counts the commits the default branch, or `--base`, has that the head does not: the commits `git rev-list HEAD..<base>` lists through `execFile`, GitHub's `behind_by`, as of the last fetch. Growth counts from the merge-base, so a branch could read 1.0× while ten merges it was never tested with had landed on main (kit-research `prs-doubled-every-45-days-vs-kit`: the red merges were a median 7 commits behind). Report only; it never fails the run.
