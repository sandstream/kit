### Added

- `--workspaces-only` flag for `scripts/verify-published-versions.mjs` and a `workspace-versions` check in `.github/workflows/ci.yml` that catches workspace packages under `packages/` changed without a version bump on pull requests instead of at publish time.
