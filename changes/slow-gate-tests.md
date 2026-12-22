### Fixed

- **Gate tests that start kit once per case no longer come close to the 180 s file limit.** Four test
  files ran every case through `dist/cli.js`; they now run `dist/gate.js`, the entry the hooks run.
  One of them had timed out in CI on a pull request that did not touch it.
