### Changed

- **`kit scan` no longer prints a merged finding as `[osv-scanner+trivy+grype]`.** kit merges
  findings by advisory id, so a row that names several scanners is one advisory record each of them
  reported, often from a shared feed. The bracket read like three independent confirmations. A
  merged row now reads `[osv-scanner, trivy, grype: same advisory id, not independent
  confirmations]`; a single-scanner row is unchanged, and so is the `--json` `scanners` array.
  `docs/INSPECTION_COMMANDS.md` describes the merge. Found by kit-research
  `lean-kernel-checker-diversity-vs-kit`.
