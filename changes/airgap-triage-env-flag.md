### Security

- **`kit triage` now tells the triage script that air-gap is on, also when no mirror is set.**
  Before, `airGapTriageEnv` passed only the mirror addresses from `[air_gap]` in `.kit.toml`. With
  `enabled = true` and no mirror, `triage.py` saw no air-gap signal at all, so a lookup that skips
  public services under air-gap (the OSV advisory check for npm and pip) would still ask the public
  host. The function now adds `KIT_AIRGAP=1` whenever air-gap is enabled. `triage.py` on main does
  not read `KIT_AIRGAP` yet, so this changes nothing until the advisory check lands.
