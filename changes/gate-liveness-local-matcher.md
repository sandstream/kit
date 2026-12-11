### Fixed

- `enforcement gate liveness` now passes when `.claude/settings.local.json` covers `Bash|PowerShell` (or `Bash|PowerShell|WebFetch` for `gate-egress`) alongside a git-tracked `.claude/settings.json` that still carries an older `Bash`-only matcher.
