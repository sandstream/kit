### Security

- **`kit gate-egress` denies a hook payload that is not JSON, as `gate-bash` has since #1316.** It
  read a body it could not parse as "nothing to gate" and exited 0, so a truncated payload that
  still carried `curl https://…`, a JSON `null`, or plain text passed the egress gate while
  `gate-bash` refused the same body. Now each is refused with "the hook payload is not a JSON
  object" and a `gate-egress` audit line. An empty body still passes, as it does for `gate-bash`
  today. Measured with Claude Code's and Codex's payload shapes through the compiled CLI
  (`src/gate-egress-payload.test.ts`); `src/gate-run.test.ts` now pins the deny for both
  `dist/cli.js` and `dist/gate.js`. Not verified on macOS: no CI job runs it.
