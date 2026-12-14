---
type: minor
---
Wire `buildRouteInventory()` into `kit monkey-test plan` and `kit monkey-test run`: auto-require auth roles when `admin` or `auth-flow` routes are discovered, and run bounded read-only unauthenticated HTTP probes on `admin` and `id-param` routes against the local server.
