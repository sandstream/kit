### Fixed

- **Hardened and aligned `action/action.yml` with kit's CLI and pinning standards.** The composite GitHub Action now accepts a pinned `version` input (defaulting to semver rather than floating `@latest`), aligns its command allowlist with the documented `install` and `setup` verbs (removing the unimplemented `team` stub), runs `kit ci` once instead of twice while writing safe heredoc `GITHUB_OUTPUT`, guards `--fail-on-warning` to commands that accept it, and pins `actions/setup-node` v7.1.0 on Node 26 (covered by `src/node-major-agreement.test.ts`).
