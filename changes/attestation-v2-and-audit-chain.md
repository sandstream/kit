### Added

- **Check attestation receipt v2 + `--ed25519` + audit-chain append (`kit check`).** Extends `.kit-check-attestation.json` with `kit-check-attestation/v2` provenance (`repo`, `commit`, `results_digest`, optional scanner `version`/`db_id`) while keeping v1 receipts verifiable, exposes `--ed25519` on `kit check` to select Ed25519 signing, and appends each `--attest` run to `.kit-audit.jsonl`.
