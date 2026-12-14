### Added

- **Check attestation receipt v2 + Ed25519 mode + audit-chain append (`kit check`).** Extends `.kit-check-attestation.json` with `kit-check-attestation/v2` provenance (`repo`, `commit`, `results_digest`, optional scanner `version`/`db_id`) while keeping v1 receipts verifiable, supports `--attest=ed25519` (and `KIT_ATTEST_ED25519`) to select Ed25519 signing, and appends each `--attest` run to `.kit-audit.jsonl`.
