### Added

- **`[agent] owner` in `.kit.toml`, and a `kit check` row `agent workflow owner`.** The row passes
  when the key names a person or team, or when CODEOWNERS names an owner for every agent config
  file (`.claude/`, `.codex/`, `AGENTS.md`, `.github/hooks/` and the other harness files
  `kit security verify-pull` names). Otherwise it warns (low) and lists the files nobody owns. The
  key is validated with the config schema: a blank or non-string owner is a config error. Found in
  kit-research `anthropic-fde-agents-playbook-vs-kit`: an agent workflow nobody answered for passed
  `kit check`.
