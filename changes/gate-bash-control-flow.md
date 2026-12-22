### Fixed

- **`kit gate-bash` reads the commands inside `case`, `if`, loops, `coproc` and `( … )`.**
  `case x in x) git push --force;; esac` and `coproc git push --force` passed, and so did
  `curl … | sh` and `git commit --no-verify` after `if`, `then`, `do`, `!` and `(`. Every check now
  sees the command as if it stood on its own. A `case` pattern (`vercel)`) is not read as a command,
  and `echo case x in` and `git log --grep do` stay ordinary words.
