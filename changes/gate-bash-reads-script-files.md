### Security

- `gate-bash` reads a script file before a shell runs it, and refuses the dangerous actions it can name there: a force push or a push to the default branch, a publish, a deploy, a merge, a secret or token read, an upload of credentials, a destructive removal, a package its triage does not pass. It reads `bash x.sh`, `sh x.sh`, `source x.sh`, `. x.sh`, `./x.sh`, `bash < x.sh` and `cat x.sh | bash`, and the scripts those run. A `git push --force` in the file passed before. The refusal names the script and the line. What kit cannot read in a script file is not refused: the command runs, and one notice names the script, the line and the reason. A `.env` that a script writes in a directory it made with `mktemp -d` gets the notice too, when kit is sure of the directory. A command typed directly is refused as before when kit cannot read it, and so is one that writes a script and runs it, unless the new text is in the command.

### Fixed

- `gate-bash` no longer refuses `rm -r` of a path outside the repository whose own directory does not exist, such as `rm -rf /tmp/absent/x`: git called the path invalid, and kit read that as a failed `git status`.
- `gate-bash` no longer takes the service name in `docker compose exec agent rm -f x` for an agent started with its approvals off, or `env | grep -q TOKEN`, which prints nothing, for a token read.
- `gate-bash` no longer stops with a gate error on a brace choice that holds a wildcard, such as `install src/{Cargo.toml,*.rs} out`.
