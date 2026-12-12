### Added

- **The weekly upstream watch makes scanner bumps itself and proposes them in one pull request.**
  `node scripts/upstream-watch.mjs --apply` moves every scanner pin whose newest release outside the
  14-day cooling period is newer: `.kit.toml`, `mise.toml`, the workflows' `pip` installs,
  `contracts/upstream-watch.json` and the prose that names the version, with the feed's own publish
  time recorded (a GitHub release's `published_at`, npm's `time`, the first PyPI upload; never a tag
  date or an estimate) and one changelog fragment per run. A bump it cannot do blind is skipped and
  named: a pin next to an archive checksum (trivy, bumblebee), vendored rule data (gitleaks rules), a
  pin that asks for a re-measurement (lizard), a major step, or a missing publish time.
  `.github/workflows/upstream-watch.yml` then opens or updates ONE pull request from
  `upstream/scanner-bumps` with a GitHub App token minted for that step only
  (`scripts/upstream-bump-pr.mjs`), so CI runs on it; the owner merges it. Without the App secrets
  (`UPSTREAM_BUMP_APP_ID`, `UPSTREAM_BUMP_APP_PRIVATE_KEY`) the issue is still updated and the run
  fails with that reason when there is a bump to propose.
