### Fixed

- **The install gate no longer reads a Python version as the package.** `uv tool install --python
  3.14 x`, `uv add -p 3.12 x`, `uv pip install --python-version 3.12 x` and `pipx install --python
  python3.12 x` triaged `3.14` (or `3.12`) as a PyPI package and blocked with "package not found".
  A range such as `--python ">=3.14"` was unverifiable and blocked too. The real package `x` was
  never triaged. The gate now skips the value of uv's `--python`, `-p`, `--python-version` and
  `--python-platform`, and pipx's `--python`, and triages `x`. `uvx -p 3.12 tool` and `uv tool run
  -p 3.12 tool` read `-p` as npm's `--package` and triaged `3.12` instead of `tool`; for uv, `-p`
  is now the interpreter. `-p` is skipped for uv only: npm,
  pnpm and npx read it as `--package`. Found by kit-research `aip-procedures-vs-kit`, from the
  AIP installer.
