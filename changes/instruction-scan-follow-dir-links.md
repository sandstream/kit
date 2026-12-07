### Fixed

- **`kit triage instructions` follows a symlinked folder instead of skipping it.** A linked
  `.claude/rules/` folder, a linked skill folder or a linked `.claude` folder was skipped without
  a word, and the scan said "no finding" and complete although the linked folder held a flagged
  line. Claude Code loads a symlinked `.claude/rules/` folder, so kit now reads what the agent
  reads. A file reached through a link to outside the scanned folder is read and named as such in
  `outsideRoot`; a link cycle is reported as a `link-cycle` gap; a dangling folder link makes the
  scan incomplete (`dangling-link`). Found by a research note on cross-agent memory repositories.
