### Added

- **The upstream watch asks OSV about the pinned scanners every day.** When OSV lists an advisory
  against a scanner version kit pins, and the first release that fixes it is still inside the 14-day
  cooling period, the bot's scanner pull request proposes that release with the OSV waiver the cooling
  test asks for. A fix that needs a person (Trivy's checksum, a major step) is named in the
  `upstream-drift` issue. The report lists the pins OSV could not be asked about: gitleaks, scc,
  hadolint and bumblebee have no known OSV package (`src/upstream-advisory-bump.ts`).
