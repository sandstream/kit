### Fixed

- **GitHub's stateless installation tokens (`ghs_<app id>_<JWT>`) are recognised and redacted.**
  GitHub has issued every new installation token in this form since 2026-10-02, about 520
  characters long. The 40-character `ghs_` pattern stopped at the `_` after the app id, and the
  `jwt` pattern needs a word boundary before `eyJ`, so kit neither redacted nor reported these
  tokens. That includes the `GITHUB_TOKEN` in every Actions job.
- **Slack workflow tokens (`xwfp-`) are recognised.** Slack's token docs list them next to `xoxb-`
  and `xoxp-`.
- **A TypeScript type annotation such as `key: DocumentRegistryBucketKey` is no longer reported as
  a keyed secret.** Neither is a URL whose password is a placeholder (`${password}`, `{{ pw }}`,
  `<password>`, `$DB_PASSWORD`). Redaction still masks both. TypeScript's own `.d.ts` files and
  kit's `src/adapters/planetscale-db.ts` were reported before.

### Added

- **Every built-in secret pattern has a positive and a near-miss example** in
  `src/utils/redactSecrets-corpus.test-support.ts`, and each example cites the vendor's format
  document. `redactSecrets-corpus.test.ts` fails when a pattern has no example that it must match,
  when a label has no near-miss, or when an example gets the wrong verdict. The near-misses include
  the vendored GNU regex identifiers (`re_compile_fastmap_iter`) that `resend-key` used to match.
