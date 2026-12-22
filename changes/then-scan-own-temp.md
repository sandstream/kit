### Fixed

- **The `kit triage repo --then-scan` tests use a temp directory of their own.** One of them listed
  the shared one and failed when another test file cloned there at the same moment.
