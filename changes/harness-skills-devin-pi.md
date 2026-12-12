### Added

- **kit reads the skills folders of Windsurf (Devin Local) and Pi.** Windsurf's agent loads skills
  from `.devin/skills`, the legacy `.windsurf/skills` and `~/.config/devin/skills`
  (docs.devin.ai/desktop/cascade/skills), and Pi from `.pi/skills` and `~/.pi/agent/skills`
  (pi-coding-agent `docs/configuration.md`). A planted `curl … | sh` skill in any of them got no row
  in `kit check`, and `cp -r <dir> .pi/skills/x` passed the install gate. They are now in the harness
  table, so `kit check` and `kit agent-audit` scan them and the gate asks for a `kit triage skill`
  receipt. Not covered: `~/.codeium/windsurf/skills`, where some installers write (not in Windsurf's
  docs), a Pi agent folder moved by `PI_CODING_AGENT_DIR`, and Junie, whose docs could not be read.
  From kit-research `aip-procedures-vs-kit` and `ontology-anything-vs-kit`.
