### Added

- `kit upstream check` says what it does not look up. A new part, "Other packages", lists the package files in the project's root folder and GitHub Actions, which of them Dependabot or Renovate covers, which nobody covers, and those bots' open pull requests. `--json` has the same under `updates`. Before, the command looked up its catalog of services and the runtimes only and did not say that npm packages and Actions were left out. The new part never changes the exit code.
