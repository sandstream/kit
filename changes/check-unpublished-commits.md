### Added

- `kit check` has a governance row, `unpublished commits`. It counts the commits that a checked-out worktree holds and no remote ref contains, the age of the oldest one, and the number of linked worktrees. It warns above 20 commits, at 24 hours, or above 20 worktrees. Work that never reaches a remote has no CI, no review and one copy, and no gate catches it because nothing is run. A branch kept after its worktree is removed does not count.
