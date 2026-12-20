### Fixed

- **`kit triage skill` no longer passes a skill or plugin whose code it did not read.** A script
  over the 1 MB read limit, a symlink or a file that is not UTF-8 text got the "not scanned"
  warning an image gets, so the trailhq/coffeehouse plugin, whose MCP server loads a 2.7 MB
  `server/dist/server.mjs`, printed `TRIAGE PASSED` beside `Health score: 0/100`. Unread code a
  harness can run (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`, `.py`, `.sh`, `.bash`, `.ps1`,
  `.rb`, `.pl`, or a file a plugin's hook or MCP server command names) is now a CRITICAL "cannot
  verify" that names each file and why it was not read. Images, fonts and other assets keep the
  warning, and native executables keep `TRIAGE INCOMPLETE`. A new `Verdict basis:` line above the
  verdict says that critical issues and unjudged files decide it and that the health score also counts warnings.
