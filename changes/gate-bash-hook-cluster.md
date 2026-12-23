### Fixed

- **`gate-bash` refuses two more ways past the git hooks and onto the default branch.**
  `git commit -anm'feat: x'` skipped the hooks unseen, because the text glued to `-m` hid the `-n`.
  `git push origin :` and `git push origin 'refs/heads/*'` update every matching branch, `main`
  included.
- `git commit --message --no-verify` and `git push -o --no-verify` pass: there `--no-verify` is the
  value of the option before it.
