### Added

- **An agent does not overwrite a disk.** `gate-bash` refuses `dd of=/dev/sdb`, `mkfs` and `wipefs` on a
  device, `cat x.iso > /dev/sdb`, `diskutil erase…` and `Clear-Disk`. Image files, `/dev/null` and
  reading a disk pass.
- **Agents that Orca starts count toward the 100 an hour** (`orca orchestration worker-start`,
  `worktree create --agent`, `agent launch`, `automations run`), as `claude -p` already does.
  `orca orchestration approve`, one agent answering another's permission prompt, is refused.
- **`kit memory search` names the words that no message contains**, so a list that matches only "why"
  and "not" does not look like an answer. `--json` and the MCP tool give them as `unmatched`.

### Fixed

- **`gate-bash` refuses reading or sending the sign-ins of Codex and Claude Code** (`~/.codex/auth.json`,
  `~/.claude/.credentials.json`), as it does an SSH key. `jq` counts as a reader.
- **An agent cannot change the agent settings that hold for the whole computer** (`/etc/claude-code`,
  `/etc/codex`, and Claude Code's folders on macOS and Windows), where one line turns every hook off.
- **`~/.kit/bin/kit` is replaced in one step.** Kit rewrote it in place, so it was empty for a moment, and
  an empty script lets every tool call through. A wrapper left empty by a cut-off write is written again.
- **Four kinds of text are no longer reported as secrets:** a public key, a Python type that starts with
  an acronym, a file path, and `user:password@host`.
