### Fixed

- **A Keeper Secrets Manager config in JSON is reported and masked as a secret.** `KSM_CONFIG` and
  `KSM_CONFIG_BASE64` hold a private key. kit found them as `NAME=value` and missed them in an MCP server's
  `env` block, for example in Claude Desktop's config (`src/utils/redactSecrets.ts`).
