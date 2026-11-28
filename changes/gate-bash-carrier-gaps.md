### Security

- **`gate-bash` no longer lets a carrier hide a refused command.** Property tests of the gate
  decision found commands a shell runs that the gate allowed: an install inside a `sh -c` body
  built with the POSIX single-quote escape (`sh -c 'echo '\''x'\''; npm install evil'`), an
  install or `git push --force` behind escaped backticks nested in backticks, a hook bypass
  (`git commit --no-verify`) inside `$(…)`, backticks or `cmd /c`, and a blanket install-script
  grant (`npm config set ignore-scripts false`) inside `$(…)`, backticks or a shell behind a
  wrapper (`env A=1 sh -c "…"`). Each is now refused. Found by kit-research
  `lean-kernel-checker-diversity-vs-kit`.
