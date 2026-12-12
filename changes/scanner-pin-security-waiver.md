### Added

- **A scanner's own security fix no longer waits out the 14-day pin cooling period.**
  `src/scanner-pin-cooling.test.ts` failed CI on any scanner pin younger than the cooling period, with
  no waiver, so a scanner CVE fix had to wait 14 days or be bypassed by hand. A young pin now passes
  when `contracts/upstream-pin-published.json` holds a well-formed waiver under its key, and only
  `node scripts/upstream-watch.mjs --record-pins` writes one: when OSV lists an advisory against the
  previous pin and not against the new one, and the new pin is the first published release that fixes
  it (`kit triage`'s install-time rules; `src/scanner-pin-waiver.ts`). A newer release, a release that
  only calls itself a fix, or a failed OSV lookup gets none. GitHub-release scanners are matched by the
  Go module their contract row names in `osv` (trivy and trufflehog today).
