### Fixed

- **Reduced false-positive noise in `kit self-audit` advisories.** `self-audit/unwired-code` now excludes `*.test-support.ts` helpers from production analysis (matching `self-audit/unreferenced-export`), `self-audit/toolchain-pin` no longer flags SQLite `db.exec("BEGIN" | "COMMIT" | "ROLLBACK")` calls as CLI binaries, and `self-audit/env-trust` now also inventories `process.env.CI` skips and security-relaxation env vars (`KIT_ELEVATED`, `KIT_AUDIT_ANCHOR`, `KIT_MEMORY_ALLOW_UNSAFE`).
