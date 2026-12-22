### Security

- **`kit gate-bash` reads four more places where a command hides.** A command in `<(…)` or `>(…)` was
  read for package installs only, and is now read by every check. So are the later lines of a
  `powershell -c "…"` string, and a backtick command that stands after a backtick in quotes, after an
  escaped one or in a comment. `rm -r` with more than 16 paths is refused when the work tree has
  uncommitted changes; before, the paths after the sixteenth were not checked.

### Fixed

- **`kit gate-bash` no longer refuses a `$(…)` or a backtick that is only text.** A command such as
  ``git commit -m 'never run `git push --force`'`` or `echo '$(npm i x)' | head` passes when each part
  of it only prints, searches or sends its arguments and writes no file. The same text in single
  quotes stays refused where something can run it (`bash -c '…'`, a pipe into a shell, a git alias, a
  file).
