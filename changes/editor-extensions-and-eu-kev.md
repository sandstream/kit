### Added

- **`kit check` says when an installed editor extension is a known malicious one.** The new row
  `editor extensions` reads what VS Code, Cursor, VSCodium and their forks have installed and compares
  it with OSV's list. A listed release fails. The list is downloaded whole once a day, so no extension
  name leaves the computer. In an air gap only the saved list is read.
- **A vulnerability that ENISA lists as exploited counts like one CISA lists.** `kit scan`, `kit watch`,
  `kit gha-audit` and the Go check read ENISA's EU KEV beside CISA KEV. A finding on either list fails
  the scan. `--strict` also fails when ENISA's list could not be read.
- **`gate-bash` refuses commands that turn off macOS's own protections**: the firewall, disk
  encryption, integrity protection, the download quarantine, the malware scanner and security updates.
  It also refuses a write to `/etc/sudoers` or `/etc/sudoers.d`. `kit triage skill` reports the macOS
  commands in a skill's scripts.

### Fixed

- **A split answer from OSV no longer reads as a whole one.** OSV divides a very long answer into
  pages. Triage and the dependency check now say that the lookup was incomplete, and still fail on a
  malicious package in the part they got.
