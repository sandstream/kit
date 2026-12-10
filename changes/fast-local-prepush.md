### Changed

- `scripts/prepush.mjs` runs its independent post-build verification gates (and Semgrep rule packs) concurrently while reporting in deterministic step order, and `.githooks/pre-commit` / `.kit.toml` use incremental `npm run build:dev` instead of a full clean rebuild on every commit.
