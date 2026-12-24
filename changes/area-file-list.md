### Added

- `contracts/areas.json` places every source file under `src/` in one of the eight areas of ADR-0014 (keys, supply chain, agent gates, review, audit, memory, platform, command surface). A file's area is its exact entry, or else its longest matching prefix. `src/areas.test.ts` fails when a source file has no area, when an entry is listed twice or matches no file, and when an exact entry only repeats a prefix. The list is a protected path, so a person merges a change to it. Every area's owner is the person; nothing is delegated yet.
