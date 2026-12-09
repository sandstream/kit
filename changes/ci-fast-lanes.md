### Changed

- **Faster pull-request CI pipelines without weakening required gates.** `windows.yml` now fans out across 8 weight-balanced shards instead of 4, prose-only pull requests skip secondary runtime matrices (`windows-shard` and `linux-node-22`) while still running the full primary Linux Node 26 test suite and every static/ADR/skill/security gate, pull-request runs cancel superseded commits in `ci.yml`, `windows.yml`, `security.yml` and `docker-build.yml`, and `agent-review-gate.yml` caches npm and compiles `build:prod` only.
