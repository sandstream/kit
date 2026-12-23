### Fixed

- **`kit gate-bash` reads a script that another script starts, when the same command wrote both.**
  `echo 'bash b' > a; echo 'git push --force' > b; bash a` passed with a notice that `b` does not
  exist yet, although its text stands in the command. A script that is written and run, then written
  and run again, is now read both times.
