### Fixed

- **The install gate triages `uv tool install --from` and `--with`.** `uv tool install` fetches the
  way `uvx` does, but the gate read only the positional name. `uv tool install --from
  git+https://github.com/a/b tool` passed with the registry name `tool` triaged, while the code
  came from git. `--with other` and `--from other` packages were never triaged. The gate now reads
  `--from` as the package to install and `--with` as more packages, as it already did for `uvx`, so
  a git source is unverifiable (blocked) and every named package is triaged. Found by kit-research
  `aip-procedures-vs-kit`.
