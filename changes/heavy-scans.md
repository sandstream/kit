### Changed

- **Heavy scans no longer pile up on one machine.** Several agent sessions ran Semgrep, trufflehog and Trivy over the whole repository at once (semgrep-core at 700 % CPU, trufflehog at 275 %).
  - `kit check`, `kit scan` and `scripts/prepush.mjs` take a machine-wide lock (`~/.kit/locks/heavy-scan.json`) before a heavy scan, so a second session waits. A lock whose process is gone, or older than 30 minutes, is taken over; after 10 minutes the scan runs anyway. Off in CI and with `KIT_HEAVY_SCAN_LOCK=off`.
  - The secrets scan of the Git history stores its last full trufflehog scan per repository and then reads only the commits after it. A new finding or an incomplete short scan runs a full scan at once. A full scan also runs after 7 days, when `.kit-secretsignore` changes, when the history was rewritten, and with `KIT_HISTORY_SCAN=full`. CI always scans the whole history.
  - `scripts/prepush.mjs` runs Semgrep once over the changed files, with every CI pack and two worker processes, instead of every pack in parallel over the whole repository. `--semgrep-all` scans the whole repository, one pack at a time. CI is unchanged.
