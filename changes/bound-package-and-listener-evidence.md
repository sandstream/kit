### Fixed

- Grype directory findings keep file labels only when the package inventory confirms them. Kit omits placeholder lines and reports mismatched file claims as partial coverage.
- Ollama and Remote API checks warn when a default port listens on any non-loopback address. The checks use one local listener snapshot with the AI development server checks.
