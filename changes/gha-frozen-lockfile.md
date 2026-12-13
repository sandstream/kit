### Added

- **`kit gha-audit` warns on a non-frozen CI install.** A GitHub Actions workflow that runs bare
  `pnpm install`, `yarn install`, `bun install` or `npm install` without a frozen-lockfile flag
  (`--frozen-lockfile` / `--immutable` / `npm ci`) is reported as `non-frozen CI install`, closing
  the non-frozen CI resolution path highlighted by pnpm `GHSA-jg5c-8mvg-5wph`.
