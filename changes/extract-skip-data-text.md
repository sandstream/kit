### Fixed

- `extractHostsFromCommand` no longer treats URLs inside non-network prose (`git commit -m`/`--message`, single-quoted heredoc bodies to `cat`/`echo`/`printf`/`tee`/`git commit -F -`, and unpiped file-redirected `echo`/`printf` lines without substitutions) as network targets. URLs piped to shells, inside substitutions, or passed to interpreters and network tools remain checked.
