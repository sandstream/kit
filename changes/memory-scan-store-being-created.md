### Fixed

- `kit check` and `kit ci` no longer report "memory injection scan failed: no such table" when another kit process is creating the memory store at that moment. A store that never held a table counts as empty. One whose tables are gone still fails the scan.
