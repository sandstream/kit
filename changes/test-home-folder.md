### Fixed

- Tests: three test files no longer use the real home folder. One wrote kit's wrapper there while
  another compared two runs, so CI could fail on a change that had nothing to do with it. The test
  runner now fails a run that changes `~/.kit/bin/kit`.
