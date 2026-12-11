### Added

- `gate-bash` (`src/install-gate-irreversible.ts`) now refuses recursive deletion commands (`rm -r`/`-rf`, `rmdir /s`, `Remove-Item -Recurse`) invoked via `xargs`, because stdin-supplied targets cannot be statically verified against protected paths.
