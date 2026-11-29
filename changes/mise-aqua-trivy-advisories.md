### Added

- Check installed mise Aqua Trivy 0.76.1 and TruffleHog 3.99.7 files against the publisher releases
  on macOS and Linux. For a matching file, report OSV advisories for the exact release. `kit check --online`,
  `kit upstream check`, and `kit watch run` can refresh the machine-local result.
  Set `KIT_OSV_RELEASE_TTL_HOURS` to an integer from 1 to 168 to change the default 24-hour cache lifetime.

### Fixed

- Mark mise Python tool advisory results as partial when OSV-Scanner reports an interrupted
  advisory lookup. Keep the findings that OSV-Scanner reported for the installed versions.
