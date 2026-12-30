### Changed

- `scripts/owner-review.mjs` now also reviews pull requests merged since the last heartbeat (or within the last 48 hours when no local heartbeat file exists), skips PR heads that already have a receipt, and records `state` (`open` or `merged`) in each receipt and summary.
- `kit owner status` now reports the number of recorded review receipts (`reviews`) for each owner agent, in both human and `--json` output.
