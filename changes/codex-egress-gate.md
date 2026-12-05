### Added

- **`kit agent-config --broker-gate` wires `gate-egress` for Codex too.** It appends a
  `[[hooks.PreToolUse]]` group of its own, matcher `^Bash$`, to `.codex/config.toml`, and with
  `--user` to `$CODEX_HOME/config.toml`. Codex sends every shell call, `exec_command` included,
  as the `Bash` tool, runs every matching hook and blocks when any of them blocks, so the group
  gates beside `gate-bash` and leaves `gate-bash`'s groups and trust hashes as they were. Codex
  runs it only once you trust it in `/hooks`; kit never writes the trust record, and the output and
  the `codex install-gate trust` row name the step. The `codex trusted hooks not kit's` row counts
  kit's `gate-egress` hook as kit's, and `enforcement gate liveness` fails, naming
  `kit agent-config --broker-gate`, where Claude Code's egress gate is wired and Codex's is not.
  Codex's `WebSearch` is a hosted tool that runs no hook (learn.chatgpt.com/docs/hooks, read
  2026-12-05), so it stays ungated, as do Codex's MCP tools; the output says so. Fail-closed as on
  Claude Code: without a verified `[scope].egress` it denies every network target it reads.
  Not verified on macOS: no CI job runs it. Item 2.5 of the kit-research decision sweep of
  2026-12-04.

### Fixed

- **`kit gate-egress` denies a command it cannot read in full.** A command list with an item that
  is not text (`["bash", "-lc", {…}]`), a command that is not text, or a shell call with no command
  passed with exit 0, because the reader dropped what it could not read; `gate-bash` already denied
  them. Measured with Codex's payload shape through the CLI.
