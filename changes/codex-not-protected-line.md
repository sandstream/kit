### Changed

- `kit agent-config`, `kit agent-config --user` and `kit setup` now say when Codex is not protected yet. Codex runs a hook only after you trust it in `/hooks`. `kit setup` printed a green mark for the Codex gate and did not name that step, and `kit agent-config --user` named it in the middle of its output. The commands now print one line in bold, with the exact hook commands to trust: `Codex is NOT protected yet: open Codex, type /hooks …`. It is the last thing `kit agent-config` reports. The line is gone once Codex runs the gates.
