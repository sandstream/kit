### Changed

- **The upstream watch checks the Sentry plugin's REST paths instead of `@sentry/cli`.** The
  plugin calls only Sentry's REST API and never runs `sentry-cli`, so the old row reported a 3 → 4
  major that could not affect it. The row `plugin-sentry/paths` now checks the nine paths the
  plugin calls against Sentry's published OpenAPI spec (`getsentry/sentry-api-schema`), with the
  undocumented short issue form and the comments path acknowledged. Its baseline is empty until a
  networked `--write-baseline` run.
