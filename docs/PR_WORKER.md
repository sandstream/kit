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
  - **Codex** also needs you: start `codex` in the `work` clone that `install` names, trust the project, and trust kit's hooks
    under `/hooks`. kit reads that record and refuses until it is there.
  - **Antigravity**: kit reads that its hook is in `.agents/hooks.json`. It cannot see whether
    Antigravity has asked you to trust it, and `status` says so. Start `agy` in the clone once.
  - **Claude Code** needs `gate-bash` and `gate-env`, and no `disableAllHooks`.
- **Codex writes, kit's script pushes.** Codex keeps its sandbox: no network, no write to `.git`. It
  edits files in a second clone, `work`. The script then takes those files as one git tree and
  - hands the repair to you when it touches a protected path (`.github/kit-protected-paths.json`), a
    widely imported file, any file or folder whose name starts with a dot (workflows, hooks, agents,
    editors), an agent instruction file such as `AGENTS.md`, a package or lock file, `mise.toml`, a
    submodule or a link out of the tree, or when the branch has another lockfile or `.kit.toml` than
    the default branch;
  - runs kit's secret scan and ADR check, which only read the tree;
  - runs build, format, lint and the tests next to the changed files **inside Codex's sandbox**,
    since they run code that Codex just wrote. They get no token, and `node_modules` is read-only;
  - pushes one commit to that branch, when it still stands where it was claimed. Never by force.

  **"Passed" there does not mean every check.** The full test suite, Semgrep, the other scanners and
  `kit review` need network or more machines, so CI runs them after the push. The comment on the pull
  request names both lists (`.github/actions/pr-follow-up/checks.json`). A failed check pushes nothing
  and counts as one of three attempts. The commit stays in `work` as `refs/kit/attempts/<sha>`.
- **Codex can read your files.** Its sandbox stops writing and network, not reading. Code that Codex
  writes, or that its tests run, can read files in your home folder and put a value, in a form the
  secret scan does not know, into a file that is pushed. In a public repository everyone can then read
  it. Look at what a Codex commit adds before you merge, and use an account that holds little.
- **The sandbox is probed before each repair.** A test command tries to write outside the branch, to
  write `.git`, and to reach a port and a socket file on this computer. If one works, or `codex sandbox` does not
  take kit's flags, no repair is claimed. This is not built for Windows, where Codex is refused.
- **The other agents keep their own permission settings,** and nobody answers their questions. Try
  one repair by hand before you rely on one.
- **The schedule holds two program paths and an id, never a token.** `worker.json` holds your `PATH`
  and the folders that select an account. The log is private, at most two files of about 2 MB.
- **`status`** shows whether the schedule is loaded, the last run and its result. **`remove`** takes
  the schedule away and leaves the clone, which can hold an agent's unpushed work.
