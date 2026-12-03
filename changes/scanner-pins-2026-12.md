### Changed

- **Semgrep 1.186.0, Trivy 0.76.2 and TruffleHog 3.100.0 are the pinned scanner versions.** The
  upstream watch (kit#859) reported newer releases. Each pin moves to the newest release that is at
  least 14 days old: Semgrep 1.187.0 and 1.188.0, Trivy 0.77.0 and TruffleHog 3.100.1 are newer
  than that. The Trivy archive checksum in `triage-deps.yml` was computed from the downloaded file
  and matches the release's checksum file. All three passed `kit triage`.
