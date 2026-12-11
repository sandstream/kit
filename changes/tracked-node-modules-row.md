### Added

- **`kit check` warns when files under `node_modules/` are committed to git.** The new
  `tracked node_modules` row counts the tracked files and names the `node_modules/` folders that hold
  them. Committed packages re-install on every clone, install scripts included, past the lockfile
  and the install gate; before, such a package showed up only as a neutral dependency-surface entry.
  Found in kit-research `stayclean-vs-kit`.
