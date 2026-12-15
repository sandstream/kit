### Added

- **CI 6- and 8-shard partition completeness tests (`src/test-shard.test.ts`).** Verifies that the 6-way Linux and 8-way Windows matrices partition every compiled root (`dist/`) and workspace (`packages/*/dist/`) test file exactly once, covers unmeasured new test files, missing/duplicate detection, fail-closed `ci-scope` behavior on bad inputs, and pins the Windows ACL authority test and `windows-native` aggregate job.
