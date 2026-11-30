### Fixed

- `kit check --json` retains pip-audit advisory IDs and verified pin positions in `requirements.txt`. If the file changes during the audit, the result keeps the advisory and package details without a file position.
