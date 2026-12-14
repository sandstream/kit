### Added

- **HAR archive redaction and `*.har` gitignore hygiene.** Add `kit security redact-har <file.har>` (`src/har-redact.ts`) to strip auth headers, cookies, sensitive query/form parameters, and secret-shaped bodies from browser/mitmproxy captures, and require `*.har` in `checkGitignore`.
