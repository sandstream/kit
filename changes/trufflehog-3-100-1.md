### Changed

- **TruffleHog 3.100.0 → 3.100.1** in `.kit.toml` and `mise.toml`. It is the newest release outside
  the 14-day cooling period: the upstream watch run on 2026-12-11 names 3.100.1, and the run on
  2026-12-07 still had it inside the period. The release page gives 23 Nov 2026 without a time. The
  recorded publish time, 2026-11-23T23:00:00Z, is the latest that date allows, so the cooling check
  can only see the release as younger than it is. The agent environment could not read the release
  API, so the time is a bound and not GitHub's `published_at`; the next
  `upstream-watch.mjs --record-pins` run with a token replaces it. `kit triage go
  github.com/trufflesecurity/trufflehog/v3@v3.100.1` passes. Changes upstream: dependency updates
  (aws-sdk-go-v2, `cloud.google.com/go/secretmanager` v1.24.0), and PrivateKey passphrase cracking
  now respects its context timeout.
