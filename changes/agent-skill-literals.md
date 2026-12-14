### Fixed

- **Kit keeps browser examples in user skills visible without blocking an unrelated project.**
  Kit reports a warning for a WebView2 port example, a Web Storage label or a URL that takes a token from a variable.
  One unexplained match still fails the check. Kit retains every source location and masks the same values as before.
