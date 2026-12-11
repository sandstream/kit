### Fixed

- `gate-bash` now allows read-only `sed` commands (such as `sed -n '1,40p' .claude/settings.json`) while continuing to block in-place (`-i`), script-file (`-f`), write/execute (`w`/`e`/`s`), and redirected forms on guarded settings files.
