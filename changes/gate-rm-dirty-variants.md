### Fixed

- **`gate-bash` asks git about more commands that drop uncommitted tracked work.** The check that
  refuses `rm -r` over changed tracked files now also covers other commands with the same effect.
  The module header in `src/install-gate-rm-dirty.ts` lists them and what stays out of scope.
