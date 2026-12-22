### Added

- **`kit pr-worker` schedules the pull request follow-up's worker on your computer.** The follow-up
  queues repairs on GitHub, but the worker that makes them had to be scheduled by hand, and nobody
  did. `kit pr-worker install codex agy` runs one worker per named agent every five minutes: a
  launchd user agent on macOS, a systemd user timer or a crontab line on Linux, a Task Scheduler task
  on Windows. A person at a terminal types the repository's name first, after kit has said what the
  worker can do; `--dry-run` shows every file and command. Each worker has its own clone, which is
  fast-forwarded before each run and refused when it is not a clean checkout of the default branch.
  `install` wires kit's gates for the agent there. A run whose gates are not in force, or a Codex whose
  sandbox cannot reach the network to push, starts nothing and claims no repair, and `status` says why.
  `status` shows the last run and its result, and `remove` takes the schedule away. The schedule
  holds no token.

### Security

- **`gate-bash` refuses `kit pr-worker install` and `run`.** They start an agent that outlives the
  session with the person's logins, like the other schedule entries the gate refuses. `status`,
  `remove` and `--dry-run` pass.

### Fixed

- **The gate liveness check no longer reads all of `node.exe` on Windows.** A hook there names node
  itself, and kit read that file, over 100 MB, as text once per hook command to look for its own
  wrapper. It took about a second each time.
