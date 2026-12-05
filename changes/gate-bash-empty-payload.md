### Security

- **`gate-bash` denies an empty hook payload: no body, or `{}`.** It read both as "no shell command
  here" and exited 0. No harness kit wires sends either (every fixture in
  `src/install-gate-payload-shape.test.ts` names a tool, an event or a command), so an empty
  payload is one kit cannot read, and it is now refused with "the hook payload is empty" and a
  `gate-bash` audit line, like the other unrecognised shapes since #1316. Still allowed: an event
  that names no tool (`{"hook_event_name":"Notification"}`), and non-shell tools, which Gemini CLI
  and Cline send to the gate for every tool. `gate-egress` is unchanged. Measured through the
  compiled CLI; `src/gate-run.test.ts` pins the deny for `dist/cli.js` and `dist/gate.js`. Not
  verified on macOS: no CI job runs it.
