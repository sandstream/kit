### Changed

- **semgrep 1.184.0 → 1.186.0** in the security workflow, the newest release outside the 14-day
  cooling period (PyPI, 2026-11-18; `kit triage pip semgrep==1.186.0` passes 88/100). Measured on
  `main` with CI's four packs (`p/security-audit`, `p/owasp-top-ten`, `p/typescript`, `p/nodejs`):
  1,416 / 1,416 / 1,086 / 1,086 files scanned, the same rule counts, 0 findings and 0 errors,
  identical in both versions; `scripts/test-semgrep-gate.py` passes with each. 1.187.0 and 1.188.0
  are inside the cooling period until 2026-12-08 and 2026-12-16.
