### Fixed

- **`gate-bash` no longer tells you to triage a package when it refuses a hook skip or a shared
  `git stash`.** `git commit --no-verify`, `HUSKY=0 git commit`, `git -c core.hooksPath=… commit`,
  a `git stash` in a repository with several worktrees and a blanket install-script grant each
  ended with "Triage it first: `kit triage …`, or install via `kit pkg <eco>:<name>`", which has
  nothing to act on there. The advice no longer follows a pattern over the reason text: a
  refusal of code nobody has triaged (a registry target, a release binary, a skills folder, an
  unresolvable install target) carries a `triage` flag where it is made, and only those print
  the advice, so a new kind of refusal starts without it.
