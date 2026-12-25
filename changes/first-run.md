### Added

- **`kit agent-config --remove` turns kit off in a checkout.** It takes out the gates, the rules blocks,
  kit's permission lines and the post-checkout hook, and leaves what is not kit's. It asks a person at a
  terminal; an agent session is refused, since it would take out the gates that hold it.

### Fixed

- **`kit init` and `kit setup` wire the agent gates when a tool cannot be installed.** Setup used to stop
  at the install step, for example without `mise`, before the gates. It now goes on, says which tools are
  missing, and still ends with "Setup finished with issues" and a failing exit code.
- **`kit init` no longer adds the vault's own command-line tool to `[tools]`.** Kit's install gate has no
  triage path for `1password` and the others, so kit refused what it had just suggested. It now links to
  the vault's install page.
- **`kit setup --mode agent` no longer ends with "unknown flag for kit check: --mode".** The final check
  read setup's own flags as its own.
- **`kit agent-config` keeps `.kit-audit.jsonl` out of commits** through the clone's `.git/info/exclude`,
  when git does not ignore it already.
