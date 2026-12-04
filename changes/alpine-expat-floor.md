### Security

- **The container image requires libexpat 2.11.0-r0.** The floor was 2.10.0-r0, which admits
  versions without the Alpine 3.24 fix for CVE-2026-124317, CVE-2026-128241 and CVE-2026-134703.
  The base tag now names its Alpine branch (`node:22-alpine3.24`, same digest), so `kit check`
  judges the floors against 3.24's security database instead of assuming the newest branch: it
  had reported the BusyBox floors as too low against 3.25, while 1.37.0-r32 is the 3.24 fix.

### Fixed

- **`kit check`'s `alpine apk floors` row reads a package written against a shell separator.**
  `apk add … patch=2.8.1-r0; \` gave the version `2.8.1-r0;`, which did not parse, so the row
  stayed unverified for kit's own Dockerfile. A `;`, `&&`, `||` or `|` at the end of a word now
  ends the package list after that word.
