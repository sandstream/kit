### Changed

- **`gate-bash` refuses `git stash` that writes or applies the stash when the repository has more
  than one worktree.** `refs/stash` is shared by every worktree, and one agent's `git stash pop`
  once applied another agent's stash and swapped changes between two sessions; the rule was prose
  in kit's `CLAUDE.md` only. Plain `git stash`, `push`, `save`, `store`, `pop`, `apply` and
  `branch` are refused there, with the number of worktrees and the alternatives (a WIP branch, a
  separate worktree, `git show origin/main:<path> > <path>`). `list`, `show` and `create` stay
  allowed. The worktrees are counted with `git worktree list --porcelain` in each directory the
  command may run git in (`cd`, `git -C`); when they cannot be counted the writing forms are
  refused (fail-closed). A repository with one worktree keeps today's rule: only `drop` and
  `clear` are refused. See `docs/INSTALL_GATE.md`.
