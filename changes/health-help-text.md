### Fixed

- **The help for `kit health` says what it does.** It promised a deep check of tools, services and
  config. It asks the external services that the project uses, such as GitHub Actions, Vercel and
  Sentry, whether something is red there. For the machine itself, use `kit check` or `kit doctor`.
