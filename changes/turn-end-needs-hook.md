### Added

- **`kit memory install --turn-end-needs` wires an opt-in Stop hook that asks each turn to end with
  a `needs:` line.** The last non-empty line of the final assistant message must read
  `needs: none|answer|review|decision`, optionally followed by ` — <what you need>` (` - ` works
  too). When it is missing, `kit memory hook turn-end` answers Claude Code's and Codex's Stop hook
  with a `block` decision, so the turn is sent back once; `stop_hook_active` then lets it stop, so
  it never loops. kit checks the line's format with one regular expression and never judges what it
  says. The message is read from `last_assistant_message`, else from the tail of the transcript. Any
  error, unreadable payload or unreadable transcript allows the stop: this is a format nudge, not a
  security gate. Without the flag nothing changes; `kit memory uninstall` removes the hook. Other
  harnesses are not covered.
