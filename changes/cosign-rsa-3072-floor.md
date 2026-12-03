### Changed

- **`kit triage release` refuses a cosign key that is RSA under 3072 bits, or a type cosign does not
  import.** Before, any RSA or ECDSA public key given as `--cosign-key` was accepted, so a signature
  from an RSA-512 key passed exactly like one from RSA-4096. The check now reads the key's type and
  size first and fails an RSA key under 3072 bits (NSA's stopgap minimum, the owner's floor) with
  the size and the floor in the detail, and fails any key that is not RSA, ECDSA P-256, P-384 or
  P-521, or Ed25519 (the types cosign's `import-key-pair` accepts). A release that passed with an
  RSA-2048 key now fails. The pass line names the key, for example `(RSA 4096)`. Found by
  kit-research `rsa-2048-ai-lab-rumor-vs-kit`.

### Fixed

- **`kit triage release` verifies cosign signatures made with an Ed25519 key.** cosign signs the
  file itself with Ed25519 (no prehash), and kit always hashed it with SHA-256 first, so a valid
  Ed25519 cosign signature failed as `does not verify`.
