### Security

- **`verifySignature` in `src/identity.ts` accepts Ed25519 keys only.** It is documented as
  verifying an Ed25519 signature, but it called node's `verify(null, ...)`, which also verifies
  RSA, ECDSA and Ed448 signatures, so a valid RSA-1024, RSA-3072, P-256 or Ed448 signature came
  back `true`. A non-Ed25519 key in `.kit-policy.signers` or another trust set would have been
  honoured for policy, profile, approval-token, shared-memory, audit and revocation signatures.
  It now returns `false` for any key whose type is not `ed25519`, and still never throws. No
  caller needs another key type: every signer kit holds or fronts (the file key and
  `KIT_KEYSTORE=command`, which is told `KIT_SIGN_ALGO=ed25519`) is Ed25519. Found by the
  research note on the 2026 Anthropic and OpenAI cryptography statement;
  `src/identity.test.ts` pins the refusals. Not verified on macOS: no CI job runs it.
