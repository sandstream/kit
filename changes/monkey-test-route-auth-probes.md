### Added

- **Route-inventory authz probes in `kit monkey-test`.** Wire `buildRouteInventory()` into `kit monkey-test plan` (auto-requiring auth roles on `admin`/`auth-flow` routes) and `kit monkey-test run` (bounded read-only unauthenticated HTTP probes on `admin` and `id-param` routes).
