### Security

- Bumped the `hono` devDependency override from `4.13.16` to `4.13.26` (published 2026-12-12, outside the 14-day cooling period), the first patched release for `GHSA-fchq-xxfc-3c5m` (low, AWS Lambda adapter `Host` header path confusion; kit does not ship `hono` as a runtime dependency or use the affected adapters).
