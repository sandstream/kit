### Added

- Heartbeat receipts for owner agents (ADR-0014 step 4). An area in `contracts/areas.json` can name an owner agent (`agent`: deputy, the date the person last confirmed it, and the most hours between heartbeats). `kit owner heartbeat <area>` records that the owner ran, `kit owner status` shows each owner, and the new `kit check` row `owner heartbeats` warns on a missing, old or future-dated heartbeat and on a confirmation older than 90 days. No area has an owner agent yet, so the row passes.
