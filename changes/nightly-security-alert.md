### Added

- **The nightly security run now opens an issue when it fails, and closes it when a later run is
  green.** `security.yml` failed on 2026-12-08, -09 and -10 and no one was told. A final job,
  `nightly-alert`, runs only for the schedule and manual runs on main, keeps ONE issue labelled
  `nightly-security` with the run link and the jobs that failed or were cancelled, and is the only
  job in the workflow that may write issues.
- **kit's own lockfiles are checked against OSV every night.** `npm audit` reads the npm advisory
  database only, so a `MAL-` (malicious package) record never reached the nightly run. The new
  `osv-lockfiles` job runs `scripts/osv-lockfile-gate.mjs` over `package-lock.json` and any
  `packages/*/package-lock.json`, through the OSV lookup kit's dependency-surface check already
  uses, and fails on a HIGH or CRITICAL advisory, any `MAL-` record, an unrated record, or a lookup
  that cannot finish. `audit-exceptions.json` can excuse a GHSA by id or alias, never a `MAL-` record.
- **CodeQL now analyses kit's workflows (the `actions` language)** in its own job, `Stage 2c`,
  which the security gate requires. The JavaScript and TypeScript job is unchanged.
