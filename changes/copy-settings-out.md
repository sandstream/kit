### Fixed

- **Two needless stops in `gate-bash`.** An agent may copy its settings file to another place
  (`cp ~/.claude/settings.json /tmp/before.json`), as it already could read it; a copy onto a guarded
  file, into an agent's folder, or through a link, a variable or a relative target is refused as
  before. And `cd <project> && npx <tool>` runs the tool installed in that project instead of being
  triaged as a new download; a folder without the tool, or one kit cannot read from the command, is
  triaged as before.
