### Fixed

- **`kit check` no longer rewrites `~/.kit/bin/kit`, and a kit checkout no longer takes over a
  working wrapper.** In a checkout with the gates wired, `kit check --category security` (and so
  `kit check`, `kit review` and `kit usage prove`) ran the floor proof's `kit hooks add` with your
  real `HOME`, which repointed the machine-wide wrapper at whichever kit build ran the check. Run
  from a temporary worktree, deleting the worktree then broke every kit hook on the machine. The
  proof now installs its hook with a throwaway home inside its throwaway repository. Separately,
  `kit hooks add`, `kit hooks install`, `kit memory install`, `kit agent-config` and `kit setup`
  run from a development checkout now leave a wrapper that still works (its node and `cli.js` are
  both there) on the kit it runs, the Windows `kit.cmd` too, and say so; `KIT_WRAPPER_ALLOW_DEV=1`
  pins the checkout on purpose. A wrapper whose kit is gone is still repointed, and an installed kit
  still wins over a checkout. Four test files that wrote the developer's wrapper during `npm test` now
  run with their own `HOME`.
