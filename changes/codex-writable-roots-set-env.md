### Added

- `kit agent-audit` lists Codex's `[sandbox_workspace_write] writable_roots` and `[shell_environment_policy] set` variables from the user, profile-file and project `config.toml`. A root outside the project warns (medium for `~`, `/`, a folder above the project or an agent-config or credential folder such as `~/.ssh` or `~/.codex`); a `set` variable is named, never its value, and warns when it routes traffic, changes TLS trust or loads code (`*_BASE_URL`, `HTTPS_PROXY`, `NODE_EXTRA_CA_CERTS`, `NODE_OPTIONS`, `LD_PRELOAD`, …).
