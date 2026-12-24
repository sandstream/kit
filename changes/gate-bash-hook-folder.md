### Security

- `kit gate-bash` refuses a command that removes or moves away the `.claude` or `.codex` folder while it holds kit's gate hooks (`rm -rf .claude`, `mv .claude old`, `git rm -r .claude`, `find .claude -delete`). It refused `rm .claude/settings.json` only. The same settings file changed through `timeout` or `nice` is refused too, and reading it that way is allowed. A person can still remove the folder.
