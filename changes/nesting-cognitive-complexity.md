### Added

- **`kit standards` limits nesting depth and cognitive complexity per JavaScript and TypeScript
  body.** The TypeScript compiler worker now measures, from the syntax tree, the deepest nesting of
  `if`, loops, `switch`, `catch` and `?:` in each body, and its cognitive complexity as defined in
  SonarSource's white paper "Cognitive Complexity: A new way of measuring understandability". Two
  new rows, `nesting depth (typescript)` (limit 4) and `cognitive complexity (typescript)` (limit
  15), ratchet like CCN: a body frozen in `standards.nesting_metrics` or
  `standards.cognitive_metrics` may fall but not rise. CCN scores a function nested six deep the
  same as six branches in a row; these rows fail it.
