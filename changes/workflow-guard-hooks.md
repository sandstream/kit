### Added

- `[workflow]` in `.kit.toml` names the hooks the project's own workflow depends on (AI-DLC, BMad, your own), and `kit check` fails (row `workflow guard hooks`) when one is no longer registered in the project's agent settings, or when `disableAllHooks` switches them off. Before, a workflow's guard could be removed and kit said nothing. `harnesses` is optional and names the agents that must each run every hook: Claude Code, Codex, Cursor, GitHub Copilot or Factory Droid. kit does not run or judge the workflow.
