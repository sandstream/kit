### Fixed

- **`node scripts/prepush.mjs` runs the command-surface snapshot tests when a change feeds them.**
  The tests step ran only the changed files' own tests, so #1652 (a new `kit insight wait`
  subcommand in `src/cli.ts`, `src/commands/insight.ts` and `docs/COMMANDS.md`) passed locally and
  turned main red on `subcommand-help`, `opencli` and `public-surface`. A change to a file those
  tests read (`src/cli.ts`, `src/subcommand-help.ts`, `src/commands/`, `docs/COMMANDS.md`, the
  flag surface, `contracts/*.json`, their generators) now runs them, from one table in
  `scripts/prepush-lib.mjs`, and a stale contract's failure names its regenerate command.
