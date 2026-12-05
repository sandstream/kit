### Added

- **`gate-bash` triages the launch command that `claude mcp add`, `codex mcp add` and `gemini mcp
  add` store.** `claude mcp add x -- npx -y <pkg>` exited 0, so an agent could register a server
  that runs an untriaged package at every start, outside every hook. The command after `--` (or
  from the second operand, or `claude mcp add-json`'s `command` and `args`) now goes through the
  same npx/uvx/pnpm dlx/bunx runner triage as a typed one, also through the agent's npm package, a
  shell string or `cmd /c`. An add whose command cannot be read is refused (fail-closed); a remote
  server and a local launch command pass. Found by kit-research `safe-anything-vs-kit`
  (decision-sweep-2026-12-04 item 1.2).
