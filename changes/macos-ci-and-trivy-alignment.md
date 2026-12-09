### Added

- **Added targeted macOS Apple Silicon CI workflow (`.github/workflows/macos.yml`).** Exercises darwin-specific code paths (`src/incoming-trust/` APFS DMG + `sandbox-exec`, `pkgutil`/`spctl`, `fdesetup`, `netstat`, `launchd`, and darwin path/permission helpers) on `macos-15` for PRs touching macOS paths and on a nightly schedule.

### Changed

- **Aligned Trivy waiver config between `security.yml` and `docker-build.yml`.** `security.yml` Stage 4 container scanning now passes `trivyignores: .trivyignore.yaml` so both container pipelines honor the same time-limited, path-scoped waiver policy.
