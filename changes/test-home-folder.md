### Fixed

- Tests: two test files no longer share the real home folder. One wrote kit's wrapper there while the
  other compared two runs, so CI could fail on a change that had nothing to do with it. The test
  runner now fails a run that changes `~/.kit/bin/kit`.
