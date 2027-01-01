### Added

- **Ed25519-signed pull request review receipts verifiable offline with only the public key.**
  `kit review --receipt` now signs published receipts with kit's existing Ed25519 identity
  (`src/identity.ts`), embedding `sig_alg: "ed25519"`, `public_key`, and `key_id` inside the signed
  content so ML-DSA can be added later without downgrade. `kit review verify-receipt` supports
  `--offline`, `--key <pem|fingerprint|file>`, and `--pin` (reusing fingerprint pinning from
  `src/check-attestation.ts`). Unpinned Ed25519 keys are reported as unverified, never valid; old
  HMAC receipts still verify with no silent fallback from Ed25519 to HMAC.
