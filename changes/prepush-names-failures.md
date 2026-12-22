### Fixed

- **`node scripts/prepush.mjs` names each failing test and its error.** It showed the last 25 lines of
  the run, which are passing tests and a count, so a failure further up had no name.
