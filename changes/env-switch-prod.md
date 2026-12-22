### Changed

- **An agent can no longer switch a project to production.** `gate-bash` refuses `kit env switch prod`
  in every form it reads: with `--non-interactive`, `CI=1` or a piped answer, through `npx`, `node
  dist/cli.js` or `~/.kit/bin/kit`, in a shell string, a script file or a variable. Without a terminal
  the command asked and stopped, but those spellings skipped the question and the switch was made. A
  write to `.kit/active-env.json` and the MCP tool `kit_run` are closed the same way. `dev` and
  `staging` pass as before. The person switches in their own terminal.
- **`KIT_NON_INTERACTIVE=1` is allowed before one program that is not kit**, such as `node --test`,
  `node x.js` or `pytest`. It was refused everywhere. It is still refused before kit, a shell, `npm`,
  `npx`, an unknown program, and with `export`.
