### Fixed

- **`kit check` and `kit init` now stop on an end-of-life Node on a machine with no upstream
  cache.** The `runtime: node` row read its end-of-life dates only from the cached nodejs/Release
  `schedule.json`, so on a fresh machine, or in an air gap, Node 18 or 20 read as "unverified" and
  `kit init` went on. The row now falls back to a checked-in table of Node majors and their end
  dates (`src/node-eol-table.ts`, read from nodejs/Release at commit `6065a837`) when the cache
  holds no fresh schedule: a past end date fails, a major the table does not list stays unverified,
  and a fresh cache still decides on its own. No network call is made. The weekly upstream watch
  reads a new contract, `contracts/upstream-watch-copies.json`, whose row
  `runtime/node-release-schedule` reports the table as `changed` until it is
  refreshed whenever upstream's `schedule.json` moves past the blob it was read from.
