---
type: minor
---
Add static `check-security` check (`checkPnpmGvs`) flagging `enable-global-virtual-store=true` paired with vulnerable `packageManager: pnpm@12.<10` and path-traversal package keys in `pnpm-lock.yaml` (`GHSA-jg5c-8mvg-5wph`).
