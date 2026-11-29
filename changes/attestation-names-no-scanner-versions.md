### Changed

- **`kit check verify-attestation` now says that a receipt names no scanner, rule-pack or
  advisory-database versions.** Each `scanners_ran` row holds only `id` and `status`, so a verdict
  from a scanner release known to be broken and one from its fixed successor produce identical
  receipts. The verified output prints that limit under the verdict, and
  `docs/AUDIT_ATTESTATION.md` §3 states it. Found by kit-research
  `lean-kernel-checker-diversity-vs-kit`.
