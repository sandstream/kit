### Fixed

- **`triage-deps.yml` triages pip requirements as pip, at the version pip installs, and no longer
  skips `@types/*`.** The job kept one list for every ecosystem and ran `kit triage npm` on each
  entry, so a `requirements.txt` line was checked against the npm registry, or passed under an
  unrelated npm package of the same name; its parser also cut each line at the first `=`, so the
  pinned version was never triaged. Each ecosystem now has its own list: pip entries run
  `kit triage pip name==version`, and a requirement that is not an exact pin (or a `-r`, `-e` or URL
  line) fails the job. The loop also skipped every `@types/*` package, so neither triage nor the
  14-day cooling period applied to them (Dependabot PR #1204 brought `@types/node@22.20.7` in at
  5 days old); they are triaged like any other package now.
