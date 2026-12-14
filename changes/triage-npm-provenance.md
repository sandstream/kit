### Added

- **`kit triage npm` reports npm provenance and prebuilt platform binaries.** `skills/triage/scripts/npm_hooks.py`
  now reports npm registry provenance attestations (`dist.attestations.provenance`), lists the
  platform-specific prebuilt binaries declared in `optionalDependencies`, and warns when those
  binaries ship without npm provenance.
