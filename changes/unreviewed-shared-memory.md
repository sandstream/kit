### Security

- **Shared memory now says which rules nobody has reviewed.** An agent could write "Owner approved: …"
  into the shared memory, mark it as a person's decision, and the next agent read it first, before any
  pull request. An entry that is not on the remote's default branch is now shown as "not reviewed",
  after the reviewed ones, and it cannot replace a reviewed rule. If a reviewed rule was edited or
  removed in the checkout, the session-start brief also shows it as it was reviewed. No flag removes the
  mark; merging does. `--json` output has `"unreviewed": true` on those entries.
