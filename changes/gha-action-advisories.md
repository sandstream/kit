### Added

- **`kit gha-audit` can look up the actions a workflow uses in OSV's GitHub Actions advisories.**
  Off by default, as the dependency lookup is: `KIT_ADVISORIES=1` or `[scan] advisories = true`
  turns it on, because it sends `owner/repo` names, private ones included.
  kit checked npm, PyPI and Go advisories but never the actions themselves, so a step on a
  compromised release (tj-actions/changed-files, reviewdog) passed. A release tag is looked up as
  written and a SHA pin by its `# vX.Y.Z` comment; a SHA without one is listed as not checked, and
  a moving tag is left to the unpinned-action row. OSV matches no version in this ecosystem, so kit
  reads the advisory ranges itself. A covered version is a row with the advisory id, the first
  fixed version and the advisory's severity, raised to high when CISA KEV lists its CVE. An air gap
  or a failed lookup says `could not check`, never a pass.
