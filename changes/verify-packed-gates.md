### Added

- Added `scripts/verify-packed-gates.mjs` and a `packed-gates` CI matrix job (Linux and Windows) that packs the tarball, installs it into a temp prefix, and verifies allow, deny, and fail-closed (`exit 2`) behavior through both the installed `dist/cli.js` and `dist/gate.js` entries (Phase 3 of the fast gate startup plan).
