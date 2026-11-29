### Fixed

- **`gate-bash` refuses `git worktree remove --force` as discarding uncommitted work.** A forced
  worktree removal deleted a worktree holding an untracked file with exit 0, while `git clean -fdx`
  and `git branch -D` were already refused as commands that cannot be undone. `--force`, `-f` and
  their prefixes now get the same refusal as `git clean -f`; plain `git worktree remove` (which git
  refuses on a dirty worktree) and `git worktree prune` stay allowed. Found by the kit-research note
  `ub-mode-vs-kit`.
