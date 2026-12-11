### Changed

- **semgrep 1.186.0 → 1.187.0** in the security workflow, the newest release outside the 14-day
  cooling period (PyPI, published 2026-11-24, recorded with `upstream-watch.mjs --record-pins`;
  `kit triage pip semgrep==1.187.0` passes 88/100). Measured on `main` with CI's four packs
  (`p/security-audit`, `p/owasp-top-ten`, `p/typescript`, `p/nodejs`): 1,611 / 1,611 / 1,186 / 1,186
  files scanned, 101 / 256 / 74 / 36 rules, 0 findings and 0 errors, identical in both versions;
  `scripts/test-semgrep-gate.py` passes its 50 tests with 1.187.0. 1.188.0 and 1.189.0 are still
  inside the cooling period.
