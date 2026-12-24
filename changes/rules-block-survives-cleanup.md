### Fixed

- `kit agent-config` no longer deletes a project's own rules after its block in `CLAUDE.md`, `AGENTS.md` or another rules file lost its end marker. The first run added a second block, and the next one replaced everything between them. With another marker lost or reworded, each run added one more copy. A damaged or doubled block now becomes one whole block again, and every line kit did not write stays. `kit check` (`agent block liveness`) warns about such a block.
- `kit agent-config` no longer hides `AGENTS.md` from Claude Code. Claude Code reads `AGENTS.md` only while there is no `CLAUDE.md`, and kit created one with only its own block. It now creates `CLAUDE.md` with `@AGENTS.md`, and repairs a `CLAUDE.md` that holds nothing but kit's block.
- `kit check` no longer reports kit's block in `CLAUDE.md` as stale right after the first `kit agent-config` or `kit setup`.
- `kit guard` keeps your own lines in a shell startup file when the end marker of its block was removed.
