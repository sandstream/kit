### Added

- The first owner agent, for area 6 (memory and context), in shadow mode (ADR-0014 step 5). `.claude/agents/memory-owner.md` defines it; `scripts/owner-review.mjs` gives it each open pull request that changes the area, with no tools and the diff only as data, and records its verdict (approve, refuse or escalate) and a heartbeat. The workflow `owner-memory.yml` runs it once a day on the repository's own self-hosted runner, never on a pull request, with read-only permissions. The verdict changes nothing; the person merges.

### Changed

- The `owner heartbeats` row of `kit check` checks heartbeats only on a machine where an owner agent runs (`.kit/owners/` exists). Elsewhere it checks the person's confirmation date.
