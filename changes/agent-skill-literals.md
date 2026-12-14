### Fixed

- **Kit keeps browser examples in user skills visible without blocking an unrelated project.**
  Kit reports a warning for a WebView2 port example, a Web Storage label or a URL that takes a token from a variable.
  One unexplained match still fails the check. Kit retains every source location and masks the same values as before.
- **Kit checks the path and contents of its own triage skill.**
  The audit exempts only a file at its installed path with the same bytes as the packaged file.
  Kit no longer hashes every user file to identify its own copy.
