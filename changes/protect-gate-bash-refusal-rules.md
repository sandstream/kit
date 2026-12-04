### Security

- **The `permissions` protected-path class now covers `gate-bash`'s refusal rules outside
  `src/install-gate*`.** `src/gh-token-actions.ts` decides which GitHub commands the gate refuses
  (`gh pr merge`, `gh secret set`, `gh workflow run`, `gh auth token`, ...) yet was in no class of
  `.github/kit-protected-paths.json`, so an agent pull request could weaken those refusals and be
  approved without the owner. The class, and kit's built-in default rules, now also hold
  `src/gh-token-actions*`, `src/gate-bash-*` (the carriers the gate reads through and its hook
  matcher) and `src/gate-self-edit*` (the refusals of edits that would unwire a gate or a deny
  rule). Found by kit-research `decision-sweep-2026-12-04`, item 0.8.
