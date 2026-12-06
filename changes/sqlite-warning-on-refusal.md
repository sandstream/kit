### Fixed

- **A gate refusal no longer opens with Node's SQLite experimental warning.** A refusal writes
  an audit row under the audit write lock, which is a SQLite file, so on Node 22 and 24 every
  refusal began with two lines of "ExperimentalWarning: SQLite is an experimental feature".
  `src/utils/sqlite.ts`, the one place kit loads `node:sqlite`, now drops that one warning while
  it loads the module; every other warning still prints. Node 25.7 and later no longer emit it.
