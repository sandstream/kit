### Added

- **Gate-fire proof command (`kit gate-test`).** Adds a harmless one-time test command
  (`kit gate-test fire <code>`) that `gate-bash` always refuses and records with the one-time code,
  detected harness (Claude Code, Codex, Antigravity, etc.), realpath folder, active config folder,
  kit version, and timestamp. If the command executes without a firing hook, it does nothing else
  (no install, no network), records `did-not-fire`, explains in plain words that the gate did not
  fire, and exits non-zero. `kit gate-test verify <code>` accepts only a recorded refusal for an
  issued, unexpired, unused code as proof and never infers proof from hook configuration.
