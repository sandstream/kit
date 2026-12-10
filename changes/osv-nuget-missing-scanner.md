### Fixed

- **`kit check` now warns when `osv-scanner` is absent on NuGet repositories (`packages.config`, `packages.lock.json`).**
  Both NuGet lockfile names were listed in `DELEGATE_FILES` for recursive OSV scans but omitted
  from `CHECK_FILES`, so `.NET` repositories without `osv-scanner` installed silently reported
  `skip — no applicable manifests for OSV`. Found in the kit-research note on NemesIIS and
  iis2bleed.
