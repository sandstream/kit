### Added

- Added the `frozen base images` check (`src/check-frozen-base-image.ts`) wired into `kit check --category security`: warns when a Dockerfile pins a base image by `@sha256:` digest with no `docker` ecosystem in `.github/dependabot.yml` and no Renovate config (Phase 4 of `docs/plans/2026-11-01-node-runtime-policy.md`).
