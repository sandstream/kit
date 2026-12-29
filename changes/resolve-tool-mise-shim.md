### Fixed

- `resolveToolBin` now returns `null` when `mise which` finds no installed version and `which`/`where` only locates a mise shim, preventing an agent session from triggering an automatic tool download via the shim.
