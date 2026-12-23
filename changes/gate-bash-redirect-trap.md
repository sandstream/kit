### Fixed

- **`kit gate-bash` reads a command behind a redirection, in a `trap`, and after `$'…'`.**
  `>/dev/null git push --force`, `git 2>&1 push --force` and `trap 'git push --force' EXIT` passed,
  and `echo $'it\'s'` hid what came after it. `$'\x67it'` is now read as `git`.
- The check for skipped git hooks no longer reads the text of a here-document that is only data, so
  a note that quotes `git commit --no-verify` is not refused.
