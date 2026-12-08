### Fixed

- **`max_child_agents` also counts agents started through `Workflow` and headless CLI runs in Bash.**
  `kit gate-limits` counted only the `Task` and `Agent` tools, so a session could pass the cap
  with the `Workflow` tool or with `claude -p` / `claude --print` / `codex exec` in a Bash call
  (kit-research `t3code-test-snap-vs-kit`). A `Workflow` call now counts as one agent: the hook
  sees it before the script runs and cannot tell how many agents it starts, so it counts the
  floor. A Bash call counts as one when it runs one of those commands, read through the same
  carriers as `gate-bash` (`sh -c`, `npx`, a pipeline). `claude --version`, `codex login`,
  `SendMessage` (it resumes an agent that was already counted) and other tool calls are not counted.
