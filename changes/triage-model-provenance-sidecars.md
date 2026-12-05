### Fixed

- **`kit triage model` checks a `.sha256` sidecar instead of trusting that it exists.** Any
  `<model>.sha256` or `<model>.sig` next to the file counted as verified provenance, so a wrong
  hash or an empty signature dropped the *unverified provenance* finding. kit now streams the file
  through stdlib SHA-256 and compares it with the sidecar (a bare hash, a GNU `sha256sum` line or
  a BSD line); a different hash, several hashes, or none is a high-confidence *checksum mismatch*
  and fails. A `.sig` is reported as *signature present, not verified* and no longer counts as
  provenance: kit does not verify it here (`kit triage release --minisign-key|--cosign-key` does).
  Found by the kit-research note on local-model harnesses.
