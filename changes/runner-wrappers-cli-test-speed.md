### Fixed

- **The runner-wrapper CLI test no longer runs into the 180 s per-file timeout on loaded CI
  shards.** `src/install-gate-runner-wrappers-cli.test.ts` spawned the compiled CLI 119 times
  (about 64 s on a quiet machine) and timed out on busy Linux shards. Four rows still go through
  `kit gate-bash`; the rest run the same decision, `decideBashGate`, in-process with the same
  assertions, and each spawned row must agree with the in-process verdict. The file now takes
  about 2.5 s; no case was removed and the timeout is unchanged.
