### Added

- **kit's script commits and pushes a Codex repair, so Codex needs no network.** Codex edits files in
  its own clone, inside its sandbox. The pull request worker then checks the result and pushes one
  commit to the claimed branch, never by force and never to the default branch. Build, format, lint
  and the nearest tests run in `codex sandbox`, because they run code that Codex wrote; the full test
  suite and the scanners are left to CI, and the pull request comment names both. A change to a
  protected path, a workflow, a hook or `package.json` goes to the owner. The sandbox is probed
  before each repair, and a Codex whose sandbox does not hold claims nothing. Not on Windows.

### Fixed

- **`kit pr-worker status` says why a run failed.** It showed only the exit code.
