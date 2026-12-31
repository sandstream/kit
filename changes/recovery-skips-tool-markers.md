### Fixed

- **The session-start brief shows what was said, not empty tool-call markers.** kit stores a tool call
  as `[Tool: Bash]` and its result as `[Tool Result]`, and the brief took the newest six rows whatever
  they held. In one long session 65 % of the stored rows were only such markers, so about four of the
  six lines said nothing. They are now skipped, also in the brief's own count and in
  `kit memory suggest`. Search is unchanged.
