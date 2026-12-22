### Fixed

- **The "default branch required reviews" row reads every spelling of a Claude Approvals rule.** A
  policy that wrote `"claude": "approves"` with a quoted key, or put the value on the next line, let
  Claude give the one required approval while the row passed.
