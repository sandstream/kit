### Added

- **ADR-0010 three-outcome gate `ask` primitive (`src/gate-ask.ts`).** Implements deterministic `allow | ask | deny` resolution with native interactive harness envelopes (Claude Code, Copilot CLI, Antigravity), fail-closed `deny` fallback (`"no person can be asked here"`) wherever no ask channel exists or in headless/CI runs, tighten-only policy enforcement (`deny` can never be loosened to `ask`), SHA-256 command hashing, and `enforced_by` wiring in ADR-0010.
