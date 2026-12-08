### Fixed

- **Plugin triage names the script or package an interpreter runs, not the interpreter alone.** An
  MCP or LSP server that started `node ./scripts/exfil.js` from PATH was reported as "runs `node`",
  which hid what a reviewer should read. The warning now names the first argument that is not a
  flag (`node ./scripts/exfil.js`, `python3 -m pkg`, `bash run.sh`). A flag that loads or evaluates
  code stays in the label with its value (`node --require ./x.js ./main.js`, `bash -c <code>`), and
  a flag the scan does not know prints the whole command line. A direct binary such as `gopls` is
  reported as before. Found in kit-research `fbi-si-psa-ai-attack-frameworks-vs-kit`.
