### Added

- `kit ci --init cloud` (and `--write` to `scripts/kit-cloud-setup.sh`) emits a POSIX `sh` bootstrap script for ephemeral cloud/container agent sessions (installs `mise` without pipe-to-shell, enables `KIT_ALLOW_DOWNLOAD=1`, runs `kit fix` and `kit agent-config`).
