### Changed

- **`kit scan` exits 1 when no scanner completed.** Before, a tree where every delegate was
  missing, token-less or partial printed "No scanner completed. Scan coverage is unverified." and
  exited 0 unless `--strict` was given: a green verdict with no scan behind it. It now fails by
  default and says how to fix it. `--allow-no-scanners` keeps the old warning for a caller that
  accepts an unscanned tree; `--strict` still fails. A run where at least one scanner completed is
  unchanged: other non-running scanners stay a warning. Found in kit-research `reporecon-vs-kit`.
