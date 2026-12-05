### Changed

- **Without TruffleHog, the `secrets scan` fallback checks the CRC32 checksum of GitHub and npm
  tokens.** A `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` or `npm_` string of the documented
  40-character form is no longer reported as that token when its last six characters are not the
  base62 CRC32 that GitHub and npm put there, because neither issued it. GitHub's and npm's posts
  do not name the base62 digit order or exactly which characters are checksummed, so a token
  passes under any of the four readings. Redaction is unchanged and still masks on shape.
  `github_pat_` and the stateless `ghs_<app id>_<JWT>` token have no documented checksum and are
  still reported on shape.
