### Security

- **`gate-bash` triages a package runner or installer handed to a program kit does not know.**
  `<tool> mount stdio:// /tmp/x -- npx -y <pkg>`, `<tool> --command npx -y <pkg>` and
  `nodemon --exec "npx -y <pkg>"` exited 0 untriaged, while the same `npx -y <absent package>` was
  refused on its own, behind `timeout` and behind `claude mcp add --`. The rule is general, not a
  table of launchers: the argv after a program's `--`, or after a `--command`, `--cmd` or `--exec`
  option, is scanned like a command of its own, so only what kit already recognises (`npx`, `uvx`,
  `pnpm dlx`, `bunx`, `pipx run`, `npm exec`, an install verb, …) records anything. Programs whose
  `--` only ends options before data (`git`, `grep`, `rg`, `echo`, `printf`, coreutils) are never
  read this way, so `git log -- path`, `grep -- npx README.md`, `npm test -- --watch` and
  `node script.js -- npx` stay allowed. A launcher that hands on a runner with a package now needs
  that package to pass triage (`node launcher.js -- npx -y <pkg>` included). Found by a kit-research
  note on a tool that mounts MCP servers as a filesystem.
