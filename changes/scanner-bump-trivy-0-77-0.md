### Changed

- **Trivy 0.76.2 → 0.77.0**, the version the upstream watch names as the newest outside the
  14-day cooling period; bumped by hand because `.github/workflows/triage-deps.yml` pins the
  release archive's SHA-256. The new `TRIVY_SHA256` is the one in Trivy's own
  `trivy_0.77.0_checksums.txt`, and the 0.76.2 checksums file reproduces the hash it replaces.
  The publish time is recorded in `contracts/upstream-pin-published.json`.
