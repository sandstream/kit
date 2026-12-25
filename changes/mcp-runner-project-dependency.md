### Fixed

- `kit agent-audit` no longer says that `npx nx` in a project's MCP config "runs the newest published
  version at every session start" when the project's own `package.json` names the package. `npx`,
  `npm exec` and `bunx` then run the installed version, and fetch the newest one only when it is
  missing. The row stays a low warning and says that instead.
