### Fixed

- **`kit agent-audit` now scans Codex subagent definitions under `.codex/agents/` (and `$CODEX_HOME/agents`).**
  Claude Code subagents under `.claude/agents/` were audited for plaintext secrets and
  malware-shaped commands while Codex TOML subagents under `.codex/agents/` were omitted from
  `harness-paths.ts`. Found in the kit-research note on multi-agent departments (`heyyyy`).
