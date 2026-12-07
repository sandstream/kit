### Added

- **`kit memory pal list --limit <n>` prints the first n items by priority.** A ledger can hold
  tens of thousands of scanner findings, one per row per worktree, and the whole list as JSON was
  24 MB on one machine: too much for a status line or a mod to read, so kit-health showed `JSON
  Parse error: Unterminated string`. With `--limit`, items filed in the current project folder come
  first; within a folder, a conflict, then a failed check, then an item a person or a plan added,
  then a warning, oldest first. The text form still states the total. Without `--limit`, the list
  and its order are unchanged.
