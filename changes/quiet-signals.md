### Added

- **`kit scope` lists tests a branch made easier to pass**: a wider tolerance, a lower minimum, a higher
  maximum, an exact check turned approximate or into "is defined", and a lower coverage minimum. The
  assertion is still there, so the earlier signals did not see it. Report only, and it counts for
  `[review] flag_test_oracle` where a person has turned that on (`src/scope-test-loosened.ts`).
- **`kit check` says which source files Semgrep did not really read.** The SAST row names files that were
  too large or ignored, and files where only general text rules ran because the rule pack has none for the
  language, such as Dart and Vue with `p/default`. It changes no verdict (`src/semgrep-unread.ts`).
- **The review gate's comment lists new constants no reader can check**: 60 or more characters that mix
  upper case, lower case and digits, outside tests, lock files and data. It names the line, not the
  constant, and changes no decision (`src/review-unreadable-constants.ts`).
- **`kit triage npm` warns when a version names no source repository.** Nobody can then compare the package
  with its code. A low warning: it does not fail the triage.
- **`kit check` warns, low, when an app has sign-in and routes with an id or for admins, but no test that
  anyone is refused.** Code scanners do not find this kind of fault. It points to `kit monkey-test`, and is
  quiet when a reviewed role matrix or a test that expects 401 or 403 exists (`src/check-role-tests.ts`).
  A clean Semgrep row now says that Semgrep does not test access control.

### Fixed

- **`kit standards` says when a linter ran out of time.** The row read "ran and exited 1 without a report",
  which looks like a broken setup; it now says that it did not finish within the time limit.
