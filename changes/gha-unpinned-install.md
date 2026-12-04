### Added

- **`kit gha-audit` flags a package a `run:` step installs by name without an exact version.**
  `npm install --no-save ajv ajv-formats` resolves the newest release on every CI run, with no
  lockfile and no cooling period, so a hijacked release runs in the job on its next run
  (Shai-Hulud class). The new rule covers `npm install|i|add` (with `-g`), `npm exec`, `npx`,
  `pnpm add|dlx`, `yarn add|global add|dlx`, `bun add`, `bunx`, `pip`/`pip3`/`python -m pip
  install`, `pipx install|run`, `uvx` and `uv tool install`, at the severity of an unpinned action
  (medium). `@latest`, `@next`, dist-tags, ranges and partial versions count as unpinned; `npm ci`,
  bare installs, `pip install -r`, local paths, tarballs and git sources at a full commit do not. A
  name from a variable is reported (low) as unverifiable. Each row names the package and its
  `file:line` and suggests the exact pin or a lockfile install. Measured on `cursor/plugins`, where
  `validate-plugins.yml` installs `ajv` and `ajv-formats` this way and gha-audit reported only its
  two unpinned actions. kit's own workflows produce no finding. GitHub Actions only; variable
  values, installs inside scripts or composite actions, and flow-style steps are not seen.
