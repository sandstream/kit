### Added

- **Added targeted macOS Apple Silicon CI workflow (`.github/workflows/macos.yml`).** Exercises darwin-specific code paths (`src/incoming-trust/` APFS DMG + `sandbox-exec`, `pkgutil`/`spctl`, `fdesetup`, `netstat`, `launchd`, and darwin path/permission helpers) on `macos-15` for PRs touching macOS paths and on a nightly schedule.
