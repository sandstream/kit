### Added

- **`gate-bash` reads a repository's skills before the Skills CLI installs them.** `npx skills add
  owner/repo` was triaged on the repository's age, stars and licence only, so a well-aged repository
  with a hostile skill passed. After that triage kit now fetches the commit the command would install,
  without hooks, a password prompt or running anything, and runs `kit triage skill` on the skills it
  picks (`--skill <name>`, or all). A skill that does not pass, a repository that cannot be fetched and a
  link that leaves the repository are refused (`src/skill-source-triage.ts`).
- **`kit triage skill` warns of a script that decodes a string, writes a file and starts a program.** It
  is a warning, because real tools do this too.

### Fixed

- **`kit triage skill` no longer fails on a key that says it is an example**, such as AWS's own
  documentation key or `sk-ant-placeholder-…`. It is a warning, as a blanked key already was.
- **`kit triage repo --then-scan` scans the target when a git hook exports `GIT_DIR`.** It checked out and
  scanned the caller's own repository instead.
