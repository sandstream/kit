### Added

- **`gate-bash` gates `skills update` as an install**, with `upgrade` and a restore from the lock file.
  The sources come from `skills-lock.json` and the user's lock file; each repository is triaged and its
  skills are read. A source that is a website or another host, and a lock file that is missing or cannot
  be read, are refused (`src/skill-lock-sources.ts`).
- **`kit gha-audit --never-failed` lists the CI checks that failed in none of the last 100 failed
  runs.** A list for a person, not a verdict (`src/ci-never-failed.ts`).
