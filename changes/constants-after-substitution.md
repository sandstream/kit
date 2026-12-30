### Fixed

- `withConstants` now skips balanced `$(...)` substitutions inside double quotes instead of stopping replacement for the rest of the command, so leading path constants like `S=/tmp/out; cp "$(ls -t ... | head -1)" $S/x.png` still resolve after a computed argument while leaving the substitution body unchanged.
