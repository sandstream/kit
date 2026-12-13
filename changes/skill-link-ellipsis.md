### Fixed

- **`kit triage skill` no longer reads an ellipsis link target as a missing bundled file.** A
  SKILL.md that shows its reply format as `` `[Open the test report](...)` `` was warned that it
  "names ..., which is not there", which cost a diagram skill 12 points of its health score (76 to
  88 without it). A target of three or more dots, or `…`, is now an elided example; `.`, `..` and
  real relative links are still read. Found by kit-research `archify-vs-kit`.
