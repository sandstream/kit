### Added

- `kit consult <path>` and `kit consult --area <key>`, also the `kit_consult` MCP tool (ADR-0014 step 3): the area of `contracts/areas.json` that owns a file, its owner, its source files, the ADRs that bind it and the open ledger items that name one of its files. Read-only and zero-LLM; the ledger is opened read-only and never created. A repository without an area list gets an error.
