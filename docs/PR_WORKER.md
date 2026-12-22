# The pull request worker

`kit pr-worker <install|remove> <codex|agy|claude …>`, `install … --dry-run` and
`kit pr-worker status [--json]`. Experimental.

`.github/actions/pr-follow-up` queues repairs on GitHub, and a worker on a person's computer makes
them. `kit pr-worker install codex agy`, run at the root of a clone, schedules one worker per named
agent, every five minutes: a launchd user agent on macOS, a systemd user timer (or a crontab line)
on Linux, a Task Scheduler task on Windows. It installs nothing by default and no agent you did not
name.

- **A person installs it.** The worker starts an agent with your logins and asks nobody. `install`
  says so, then you type the repository's name at a terminal. It refuses a pipe, CI and an agent's
  session, `gate-bash` refuses `install` and `run` in an agent's shell, and read-only mode refuses
  all but `status` and `--dry-run`. A terminal alone does not prove a person (ADR-0013).
- **It checks first and names what is missing:** Node.js 22, git, `gh` signed in with a stored login
  that may push, the agent's command, a scheduler. `--dry-run` prints each file and command.
- **It works in its own clone**, `~/.kit/pr-worker/<id>/checkout`. Every run first fast-forwards it to
  the default branch. It does not start on another branch, with a changed tracked file, with commits
  of its own or when the fetch fails.
- **It starts no agent without kit's gates.** `install` wires the gates for the named agent in the
  clone. Every run checks that they are in force, with the readers `kit check` uses, before it looks
  for a repair. A refused run claims nothing and uses up no attempt. `status` names the reason.
  - **Codex** also needs you: start `codex` in the clone, trust the project, and trust kit's hooks
    under `/hooks`. kit reads that record and refuses until it is there.
  - **Antigravity**: kit reads that its hook is in `.agents/hooks.json`. It cannot see whether
    Antigravity has asked you to trust it, and `status` says so. Start `agy` in the clone once.
  - **Claude Code** needs `gate-bash` and `gate-env`, and no `disableAllHooks`.
- **It starts no Codex that cannot push.** Codex's `workspace-write` sandbox has no network unless
  `[sandbox_workspace_write] network_access = true` is set in your Codex config, and it keeps the
  clone's `.git` read-only. That setting applies to all your Codex work, so it is your decision, and
  kit never changes it. Without it the worker is refused, because each run would use up one of three
  attempts.
- **The other agents keep their own permission settings,** and nobody answers their questions. Try
  one repair by hand before you rely on one.
- **The schedule holds two program paths and an id, never a token.** `worker.json` holds your `PATH`
  and the folders that select an account. The log is private, at most two files of about 2 MB.
- **`status`** shows whether the schedule is loaded, the last run and its result. **`remove`** takes
  the schedule away and leaves the clone, which can hold an agent's unpushed work.
