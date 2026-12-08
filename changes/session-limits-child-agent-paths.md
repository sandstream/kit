### Fixed

- **`max_child_agents` also counts agents started through `Workflow` and agent CLIs in Bash.**
  `kit gate-limits` counted only the `Task` and `Agent` tools, so a session could pass the cap
  with the `Workflow` tool or with `claude -p`, `codex exec`, `gemini -p`, `opencode run` and the
  like in a Bash call (kit-research `t3code-test-snap-vs-kit`). A `Workflow` call now counts as one
  agent: the hook sees it before the script runs and cannot tell how many agents it starts, so it
  counts the floor. A Bash call counts as one when it starts any agent CLI that the nested-agent
  check knows, read through the same carriers, `ssh` and `docker exec` included. Only each CLI's
  own management forms with no prompt after them are left out (`claude --version`, `claude mcp`,
  `codex login`, `gemini --help`). A command line kit cannot read counts: over 100 000
  characters, an unclosed quote, or carriers nested past the walk's depth limit (the new
  `walkCarriers` in `src/gate-bash-carriers.ts` reports that). `SendMessage` is not counted: it
  resumes an agent that was counted when it started.
