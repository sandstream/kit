### Added

- **Local composite actions in `gha-audit`.** Follow `uses: ./…` local composite actions (`action.yml` / `action.yaml`, including nested local actions) and audit their steps for unpinned actions, unpinned installs, non-frozen lockfile installs, secret dumps/egress, and untrusted event expansions.
