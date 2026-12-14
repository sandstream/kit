### Added

- **Published GitHub advisories and release state in `kit triage` repo checks.** Adds `skills/triage/scripts/repo_signals.py` (byte-verified via `TRIAGE_SCRIPTS`) to query published repository security advisories and warn when a repository has no stable GitHub release, recording `notchecked` honestly on API errors.
