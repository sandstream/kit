### Fixed

- **`kit triage skill` no longer reads the `!` that closes an inline code span as a render-time command.** `` `println!` needs `#[unconfined]` `` in anthropics/rattle's `SKILL.md` was reported as a command `needs` that "runs when Claude Code loads the skill". Claude Code 2.1.353 matches `` (?<=^|\s)!`[^`]+` ``, so only a `!` at the start of a line or after whitespace starts one; `skills/triage/scripts/skill_scan.py` now requires the same.
