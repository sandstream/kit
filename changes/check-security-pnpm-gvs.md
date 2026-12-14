### Added

- **Static pnpm v12 GVS escape check (`GHSA-jg5c-8mvg-5wph`).** Flag `enable-global-virtual-store=true` paired with vulnerable `packageManager: pnpm@12.<10` and path-traversal package keys in `pnpm-lock.yaml` during `kit check --security`.
