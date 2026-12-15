### Fixed

- **The install gate no longer warns about a bin that the command does not run.** `npx -p cowsay
  cowsay hi` printed "npx cowthink: without a local install npx fetches ...", although the command
  names the package and runs its `cowsay` bin. On a passing `npx` or `npm exec` segment, the gate now
  leaves out the npx bin warnings of the package that the segment runs. An install
  (`npm install cowsay`) keeps the warning, because a later bare `npx cowthink` can still fetch
  another package. `kit triage npm` still lists every bin.
