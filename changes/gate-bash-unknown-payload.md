### Security

- **`gate-bash` denies a hook payload it does not recognise, and audits the deny, instead of
  allowing it.** `extractCommandsFromHookPayload` returned no command for an unknown shape, and the
  gate read that as "no shell command here", so a harness that renamed its command field passed
  every command. Now these are refused with a reason and a `gate-bash` audit line: a body that is
  not a JSON object (or not JSON at all), a command that is not text or a list, a shell tool call
  with no command, and an object that names no tool, event or command. Unchanged: an empty body, an
  event that names no tool, an empty command string, and a non-shell tool (Gemini CLI and Cline run
  the gate for every tool). A fixture per harness kit wires is in
  `src/install-gate-payload-shape.test.ts`. Cursor's entry already sets `failClosed: true`. Found
  by kit-research `open-items-2026-11-25` #6 (decision sweep 2026-12-04, item 1.5).
