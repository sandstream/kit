### Added

- `kit scan` names the first release that fixes a finding in CISA's list of known exploited vulnerabilities (`fix: lodash 4.17.20 → 4.17.21, the first release that fixes CVE-…`), and says when `kit triage` waives the cooling period for it (npm and PyPI). It asks OSV, or the `KIT_OSV_API` mirror, for those findings only, and says so when OSV names no fixed release. The package and version come from osv-scanner's report, so a finding only Trivy or Grype made gets no such line. `--json` carries it as `firstFixes`.
