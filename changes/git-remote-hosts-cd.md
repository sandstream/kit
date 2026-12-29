### Fixed

- `resolveGitTargets` / `findGitNetworkCommands` now follow sequential `cd` commands, expand `~` and literal shell variable assignments for `cd` and `git -C`, and fail closed (reporting the target as unresolved) when a preceding `cd`/`-C`/`pushd`/`popd` cannot be resolved statically.
