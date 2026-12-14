### Added

- **`fix-age` column in `kit security` advisories.** Enriches newly reported dependency advisories with best-effort OSV fix availability and age (`fix:14d`, `fix:no-fix`, or `fix:-` offline/air-gapped) via `src/advisory-fix-age.ts`.
