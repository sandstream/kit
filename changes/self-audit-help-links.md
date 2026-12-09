### Fixed

- **Self-audit rule citations now link to a page that exists.** The kit-native rules of
  `kit self-audit` (for example `R1-fail-open-ci` and `R12-dup-source`) carried a help link to
  `docs/self-audit.md` on the `master` branch. That file did not exist, and the default branch is
  `main`, so every such link in SARIF output (`helpUri`) was dead. The link now points at `main`,
  and the new `docs/self-audit.md` has one section per self-audit rule: what it catches and how to
  fix a finding. A test checks that each kit repository link in the rule catalog names a file on
  `main` with a matching heading.
