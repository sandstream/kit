### Fixed

- `kit prove-fix` no longer calls a fix proved when the test never ran on the base. A timeout, a program or build output the base does not have, or an import of a file or name the fix adds now gives "NOT proved: the test(s) could not run", and `--json` has `baseNotRun` with the reason. It read every non-zero exit as a test that caught the bug.
