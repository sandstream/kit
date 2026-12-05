### Fixed

- **The `resend-key` secret pattern no longer matches ordinary source code.** It was
  `re_[A-Za-z0-9_]{20,}`, so any snake_case identifier starting with `re_` counted as a Resend key,
  such as the functions of a vendored GNU regex (`re_compile_fastmap_iter`). Without TruffleHog, the
  `secrets scan` row reported it in 11 of 197 repos of the kit-research sweep of 2026-12-04. The
  pattern is now Resend's key shape, `re_`, 8 base58 characters, `_` and 24 base58 characters, the
  shape TruffleHog's Resend detector matches. A `RESEND_API_KEY=` value of any shape is still
  redacted by the keyed-assignment patterns.
