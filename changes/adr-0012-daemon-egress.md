### Fixed

- **ADR-0012's "What kit does not enforce" names egress from a long-running local process.** A
  daemon, mount or server that acts for the agent sends its requests outside any tool call, so the
  gates see only the command that starts it. Measured on `main` with a Claude Code and a Codex
  payload: with the opt-in, `gate-egress` refuses the start command that names the host (exit 2)
  and exits 0 on the later calls (running a mounted tool script, reading a mounted resource) that
  make the daemon send requests to it; `gate-bash` exits 0 on all of them. The list did not say
  so. The ADR stays proposed. Found by a kit-research note on a tool that mounts MCP servers as a
  filesystem.
