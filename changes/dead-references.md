### Added

- `kit check` row `instruction files naming missing files` (low warning): a line in an agent's instruction file names a file in backticks, an `npm run` script or an `@import` that does not exist. Until now only rule lines ("never", "always") were read, so in a project with five broken references kit named one; it now names four. The fifth, a folder whose parent does not exist either, looks the same as a branch or a repository name and is not guessed at. Skills, commands and subagents are not read by this row.
