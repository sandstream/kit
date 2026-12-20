### Changed

- `kit gha-audit`: the "default branch required reviews" row fails (high) instead of warning (low) when the token's identity can bypass the pull-request ruleset and the audit runs in a Claude Code or Codex session, because the agent running it holds that identity and can merge without the review. Outside an agent session it still warns (low).
