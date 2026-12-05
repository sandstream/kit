### Fixed

- **The cooling period no longer holds a security fix that `npm audit` demands while OSV lacks the
  npm record.** The security-patch waiver read only OSV, and `npm audit` reads the GitHub Advisory
  Database through the npm registry. On 2026-12-04 the two disagreed: OSV had only a CVE alias with
  git ranges for GHSA-w3gc-668g-rf8f (cross-spawn `>=7.0.0 <7.1.1`), so `kit triage npm
  cross-spawn@7.1.1` printed `TRIAGE HELD: cooling period` against a lockfile on 7.1.0 while kit's
  own `npm audit` gate failed every PR for want of that release. For npm the waiver now also asks
  the registry's bulk advisory endpoint (`/-/npm/v1/security/advisories/bulk`, on the registry
  triage already reads or its `KIT_NPM_REGISTRY` mirror; no new host), by the same rule as OSV: the
  advisory covers the version in use, not the candidate, and the candidate is the lowest published
  release outside its range. Either source is enough, and the waived line ends with
  `source: OSV` or `source: npm advisory DB`. It fails closed: a refusal from OSV stands, an
  unreadable answer or range never waives, and under air-gap only an OSV mirror is asked, as before.
