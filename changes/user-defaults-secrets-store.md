### Added

- Support `[init] secrets_store` in `~/.kit/defaults.toml` (for example `secrets_store = "infisical"`). `kit init`, `kit setup`, and MCP `kit_init` now honor the user's preferred secret backend whenever neither `--store` nor a repo marker (`.infisical.json` / `doppler.yaml`) is present, and place the recommended backend first in the interactive menu.
