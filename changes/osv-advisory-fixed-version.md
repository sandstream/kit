### Changed

- **`kit triage gem|cargo|go` names the first fixed version of each known vulnerability.** The
  OSV warning line now reads `<id> fixed in <version>` or `<id> no fixed version listed` for each
  advisory, joined by `; `, so the reader sees where to move without opening the advisory. The
  fixed version is the smallest SEMVER `fixed` event above the triaged version, the rule the
  cooling waiver already uses. Malicious-package (MAL-) records stay critical and unchanged.
