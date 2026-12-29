### Fixed

- `src/gate-bypass-ledger.test.ts` now runs against an isolated empty `HOME`/`USERPROFILE` temp directory so local `~/.agents/.skill-lock.json` files cannot affect ledger replay outcomes.
