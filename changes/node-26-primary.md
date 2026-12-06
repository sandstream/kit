### Changed

- **kit now builds, tests, publishes and ships on Node 26.** `mise.toml`, `.kit.toml`, every
  workflow's `node-version` and the Docker base image (`node:26-alpine3.24`, pinned to the
  2026-11-11 multi-arch digest, the newest outside the 14-day cooling period) name Node 26.
  `engines.node` stays `>=22.0.0`: CI's extra matrix now runs the whole suite on Node 22 instead
  of 26, until Node 22's end of life on 2027-04-30. `src/node-major-agreement.test.ts` fails when
  these files disagree on the primary major, or when the extra matrix is not the engines floor.
  The composite GitHub Action (`action/action.yml`) still sets up Node 22 in users' jobs, so the
  Node a project's own steps see does not change. macOS is unverified in CI.
