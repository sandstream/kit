### Changed

- **trufflehog 3.99.7 → 3.99.9** (`.kit.toml`, `mise.toml`), the newest release outside the 14-day
  cooling period (published 2026-11-12). The checksums files of 3.99.7 and 3.99.9 each carry a
  Sigstore signature whose certificate chains to Fulcio and names trufflehog's own `release.yml` at
  that tag and the tag's commit; both signatures verify, and the 3.99.9 Linux amd64 archive matches
  its listed hash. Measured on this repository's full history (957 commits) with kit's own
  arguments plus `--no-verification`: 37,294 chunks, 99,465,134 bytes and the same 231 unverified
  findings (same detector, commit, file, line and value) with both versions. 3.100.0 and 3.100.1
  are inside the cooling period until 2026-12-03 22:36 UTC and 2026-12-07.
