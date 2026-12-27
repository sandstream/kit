### Added

- **An agent can no longer delete a whole Google Cloud project or Azure resource group, or start a
  container with full access to the machine.** `gate-bash` refuses `gcloud projects delete`,
  `az group delete`, `docker run --privileged`, the whole disk or the engine's socket as a volume, and
  the same in `podman` and `nerdctl`.
- **A real key in `.env.example` is refused.** Only a key in a vendor's own format counts, and only when it
  does not look like a placeholder; 21 public projects' templates all pass.
- **`kit check` warns when Claude Code trusts every MCP server a project names**
  (`enableAllProjectMcpServers`), servers added later included.
- **`kit agent-audit` warns, low, in three more cases:** a skill that pre-approves Bash for any command, an
  MCP server started from a container image without a digest, and one started with unpinned
  `uv --with` packages. A skill folder with only a `skill.toml` is named as not read.
- **`kit adr check` warns when an accepted decision names a file that was deleted.** The exit code does
  not change.
- **`kit triage npm` compares provenance with the package's own repository** and warns when they differ.
  `kit triage repo` says when `go.mod` names another project.
- **`kit sentinel status --json` says when the last run finished** (`at`), and the session line says so
  when that is more than a week ago.

### Changed

- **A preview deploy asks instead of being refused** in Claude Code on your own machine. Cloud sessions,
  CI and other harnesses still refuse it, and a production deploy is refused everywhere.
- **A high or critical advisory in a pnpm, Yarn or Bun project fails `kit check`,** as it did for npm. A
  time-limited exception in `audit-exceptions.json` covers it.

### Fixed

- **`[policy].ask_commands` let the command run in Codex.** Codex continues a command its hook asks about.
  kit now asks only where the call is known to come from a harness that can ask, and refuses elsewhere.
