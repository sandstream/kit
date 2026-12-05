### Added

- **`kit agent-config --user` writes the secret-read floor and a Codex gate at user level.** It
  wrote only `gate-bash` and `gate-env` into `~/.claude/settings.json`, so a project kit never set
  up got none of the seven `Read(...)` deny rules or the sandbox `denyRead`, and Codex had no gate
  at all. It now merges the same seven `Read(...)` rules the project writer uses (credential
  directories, `.env`, `.env.*`, `.env.example` carved out) and, off native Windows, the four
  credential directories in `sandbox.filesystem.denyRead` into the user file. The user's own rules
  and keys stay, a second run changes nothing, and kit does not turn the sandbox on at user level.
  The rules join the accepted rule baseline (`~/.kit/agent-rules.json`) when one exists, so removing
  one is reported. For Codex it appends kit's `gate-bash` hook to `$CODEX_HOME/config.toml`, which
  Codex reads in every project. Codex runs it only after you trust it in `/hooks`, and the output
  says so. A config that is not valid TOML, or that cannot take the appended table, is refused and
  left as it was. The output ends with what each harness gets at user level. The other nine
  harnesses kit gates per project get no user-level floor. Found by kit-research
  `rules-that-never-load-vs-kit` (D2).
