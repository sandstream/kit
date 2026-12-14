### Added

- **Kit can read GitHub branch rules with your existing GitHub CLI login.**
  Set `KIT_GITHUB_CLI_REPO=owner/repo` for `kit check` or `kit gha-audit` to select one GitHub origin.
  A declared Kit token takes precedence. Kit makes no requests in air-gap mode.
