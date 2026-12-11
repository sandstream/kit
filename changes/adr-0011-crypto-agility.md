### Changed

- **ADR-0011 (still proposed) says how a recipient type changes without locking anyone out.** A
  new section moves files from X25519 to the age spec's hybrid `mlkem768x25519` type through a
  dual-recipient window that has an end date in the signed manifest, because a file that keeps an
  X25519 stanza stays harvest-exposed. It measures what an old kit does with an unknown stanza
  (the age spec says ignore it, so the ADR's earlier "unknown stanza is an error" now follows the
  spec), adds `manifest_version`, per-recipient `reads` and `stanza_policy`, and records that
  `node:crypto` has ML-KEM from Node 24.7 while the `engines` floor stays `>=22` until
  2027-04-30. `src/adr-0011-agility.test.ts` holds the Node claim and the section's terms.
