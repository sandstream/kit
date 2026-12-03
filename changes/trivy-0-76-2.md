### Changed

- **trivy 0.76.1 → 0.76.2** (`.kit.toml`, `mise.toml`, the CI image scans in `security.yml` and
  `docker-build.yml`, and the checksum-pinned install in `triage-deps.yml`), the newest release
  outside the 14-day cooling period (published 2026-11-05). The vendor's 0.76.1 checksums file
  reproduces the hash kit pinned (`c7cbe313…`), and the 0.76.2 archive's Sigstore bundle verifies
  against a Fulcio certificate for trivy's own release workflow at `v0.76.2`. Measured on a git
  clone of `main` with the same vulnerability database and check bundle for both versions, using
  kit's `trivy fs` and `trivy config` arguments: the same artifact type (`repository`), the same
  15 packages, 0 HIGH/CRITICAL vulnerabilities, the same one secret finding, and the same 27
  passing and 0 failing Dockerfile checks. 0.77.0 is inside the cooling period until 2026-12-15.
