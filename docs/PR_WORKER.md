# The pull request worker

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
  of its own or when the fetch fails. A new clone has no kit gates for the agent: after `install`, run
  `kit agent-config && git restore .` in it, and answer the agent's trust question once.
- **The agent keeps its own sandbox and permission settings,** and nobody answers its questions. With
  Codex's defaults (no network, a read-only `.git`) it cannot commit or push, so a repair ends as
  failed. Try one by hand before you rely on it.
- **The schedule holds two program paths and an id, never a token.** `worker.json` holds your `PATH`
  and the folders that select an account. The log is private, at most two files of about 2 MB.
- **`status`** shows whether the schedule is loaded, the last run and its result. **`remove`** takes
  the schedule away and leaves the clone, which can hold an agent's unpushed work.
