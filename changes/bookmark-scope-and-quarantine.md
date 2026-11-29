### Fixed

- **Bookmark scope.** Automatic bookmarks and inferred origins ignore quarantined messages.
  Named and numbered resume follow the bookmark list's project scope unless you pass `--global`.
- **Project recall scope.** A stored clone path with conflicting project IDs no longer widens
  automatic recall. Direct scope and global search still find the preserved records.
