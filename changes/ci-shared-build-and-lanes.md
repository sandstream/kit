### Changed

- `ci.yml` and `windows.yml` compile `dist/` once in `scope` and distribute the artifact across 6 Linux shards and 8 Windows shards (with `KIT_TEST_CONCURRENCY=3`, refreshed post-#1437 Windows test weights, and `npm ci --ignore-scripts`). `security.yml` runs production-only `build:prod`, executes the four Semgrep packs in parallel, and shares the BuildKit GHA cache in Stage 4; `docker-build.yml` updates one sticky PR comment instead of posting a new comment on each push.
