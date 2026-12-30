### Fixed

- `npmLockfileCover` now verifies git sees the working tree (`git rev-parse --show-toplevel`) before treating an empty `git ls-files` response as an untracked lockfile, reporting `could not verify lockfile tracking with git` otherwise.
