### Fixed

- `kit agent-audit` now scans extensionless project-relative hook executables (such as `.venv/bin/<tool>`) and `VAR="$CLAUDE_PROJECT_DIR/..."` assignments inside hook commands, instead of skipping hook files without a script extension.
