### Changed

- **kit's own CI runs Snyk every night instead of on each pull request.** It is a job of its own, and a
  failed nightly run opens the `nightly-security` issue. It needs the repository secret `SNYK_TOKEN`; without
  it the job scans nothing and says so.

### Fixed

- **The security docs name a Snyk package that exists.** `SECURITY.md` and `SECURITY-SCANNING.md` told readers
  to install `@snyk/cli`, which npm does not have; the package is `snyk`. `SECURITY-SCANNING.md` now describes
  the dependency scans CI runs.
