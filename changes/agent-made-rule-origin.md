### Fixed

- **A rule that an agent shares is no longer recorded as a person's decision.** `kit memory share` runs
  under the person's git name, so an agent's own one-off choice was stored as that person's: it never
  aged, ranked above everything kit derived, and was read back to the next agent as a team decision. In a
  Claude Code or Codex session an entry is now `derived` unless `--provenance operator` says that a person
  decided it, and recall marks it "not stated by a person". Entries already stored are unchanged. The
  cause was found through Anthropic's report on rules that agents make up.
