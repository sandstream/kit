### Fixed

- `git config core.hooksPath` (and `git config --local core.hooksPath`) with a single key operand and no write flag is now treated as a read instead of being refused; setting, adding, replacing, or unsetting `core.hooksPath` remains refused.
