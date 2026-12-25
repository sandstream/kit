### Added

- **A project can refuse commands of its own.** `[[policy.refuse_commands]]` in `.kit.toml` takes a
  `command`, a `message` the agent is given, at least one command it must refuse (`refused`) and one it
  must let through (`allowed`). `kit check` runs the cases through the gate's own matcher and fails when
  one no longer holds. The rules only tighten, and `.kit.toml` is unsigned, so review its diff
  (`src/project-command-rules.ts`). A program or word held in a shell variable is not matched.

### Fixed

- **`[policy].ask_commands` is no longer passed by a wrapper.** With `make release` on the list,
  `bash -c 'make release'`, `sudo make release` and `make -C sub release` ran without a question.
