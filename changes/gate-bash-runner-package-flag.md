### Fixed

- gate-bash triages the package a runner runs, not a `-p`, `--package`, `--spec` or `--from` word that
  belongs to that package's own arguments. `pnpm dlx eas-cli submit -p ios` triaged `npm:ios` and let
  eas-cli through inside its cooling period; the same held for `yarn dlx`, `bunx`, `bun x`, and for
  `uvx`, `uv tool run` and `pipx run` with `--from` or `--spec`. `npx` and `npm exec` were already right.
