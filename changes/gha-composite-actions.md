---
type: minor
---
Follow local composite actions (`uses: ./…` → `action.yml` / `action.yaml`, including nested local actions) during `gha-audit`, auditing their steps for unpinned actions, unpinned installs, non-frozen lockfile installs, secret dumps/egress, and untrusted event expansions.
