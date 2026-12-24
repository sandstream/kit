### Fixed

- `kit memory` no longer stores a turn Claude Code starts itself, such as a scheduled wake-up of a `/loop`, as the person's own words. `kit memory learn` counted each wake-up as an instruction the person repeated, and the session pickup showed it as "you". Rows already in the store stay. Claude Code only: the other harnesses' transcripts were not checked for this.
