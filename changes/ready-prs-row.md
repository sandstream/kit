### Added

- **`kit check` says so when too many finished pull requests wait for a person.** The new row
  `finished pull requests waiting` warns when more than `[governance.agent] max_ready_prs` (default
  8) open, non-draft pull requests have no conflict and every check green, neutral or skipped. It
  lists them oldest first with their age. It is a warning only: nothing is refused. It uses the
  GitHub login that the merge-rule row uses; when it cannot look, it is a skip that says why. No row
  where nothing is open or the login cannot push. Found in kit-research
  `software-singularity-vs-kit`.
