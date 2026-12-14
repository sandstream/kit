### Added

- **Data-residency allowlist `[policy] allowed_model_endpoints` (`kit agent-audit`).** Projects can declare approved HTTPS inference hosts or `.suffix` domains in `.kit.toml`; `kit agent-audit` accepts allowlisted HTTPS gateways and flags any configured endpoint outside the allowlist (without ever waiving cleartext HTTP).
