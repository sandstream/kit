### Changed

- Generic secret-shaped documentation examples (`keyed-secret`, `kv-secret`, `url-query-token`) under user skill `references/` directories now warn instead of failing critically, matching third-party plugin behavior; known vendor token formats still fail critically.
- `kit upgrade --self` now refreshes an existing managed `~/.kit/bin/kit` wrapper automatically after upgrading.
