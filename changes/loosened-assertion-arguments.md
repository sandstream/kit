### Fixed

- **`kit scope` sees a loosened `node:assert` check of a call with more than one argument.**
  `assert.equal(price(10, 200), 0)` turned into `assert.ok(price(10, 200))` gave no line, because the
  value was read up to its first comma.
