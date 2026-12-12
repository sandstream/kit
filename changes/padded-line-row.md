### Added

- **`kit check` and `kit triage skill` warn on padded lines.** A JS, TS or JSON line whose code sits
  after 200 or more spaces or tabs is off-screen in an editor that does not wrap, which is how a
  backdoor hides in a build config. The new `padded line` row counts and names the files and lines;
  `kit triage skill <path>` prints the same finding beside its score. Minified files, `dist/` and
  other build output, and `node_modules/` are not read. Found in kit-research `stayclean-vs-kit`.
