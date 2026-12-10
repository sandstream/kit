### Changed

- **Extracted `SecurityCheckResult`, `SECURITY_CATEGORIES`, `GateOpts`, and `gateStatus` into `src/security-types.ts`.** Decouples 120+ type-only and verdict importers from the 2,300-line `src/check-security.ts` orchestrator (which keeps re-exports for backward compatibility) as a zero-runtime-dependency stepping stone for the modules plan.
