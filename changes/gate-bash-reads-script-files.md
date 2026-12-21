### Security

- `gate-bash` reads a script file before a shell runs it, and refuses what it would refuse typed out: `bash x.sh`, `sh x.sh`, `source x.sh`, `. x.sh`, `./x.sh` with a shell `#!` line or none, `bash < x.sh` and `cat x.sh | bash`, and the scripts those run. A `git push --force` in the file passed before. The refusal names the script and the line. A script kit cannot read is refused with a next step: over 64 KiB, binary, a FIFO or device, a path kit cannot tell, a file that does not exist yet or that the same command writes first. A here-document written whole in the same command is read instead.

### Fixed

- `gate-bash` no longer refuses `rm -r` of a path outside the repository whose own directory does not exist, such as `rm -rf /tmp/absent/x`: git called the path invalid, and kit read that as a failed `git status`.
