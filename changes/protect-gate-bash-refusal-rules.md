### Security

- **The `permissions` protected-path class now covers `gate-bash`'s refusal rules outside
  `src/install-gate*`.** `src/gh-token-actions.ts` decides which GitHub commands the gate refuses
  (`gh pr merge`, `gh secret set`, `gh workflow run`, `gh auth token`, ...) yet was in no class of
  `.github/kit-protected-paths.json`, so an agent pull request could weaken those refusals and be
  approved without the owner. The class, and kit's built-in default rules, now also hold
  `src/gh-token-actions*`, `src/gate-bash-*` (the carriers the gate reads through and its hook
  matcher) and `src/gate-self-edit*` (the refusals of edits that would unwire a gate or a deny
  rule). Found by kit-research `decision-sweep-2026-12-04`, item 0.8.
- **The `permissions` class also holds the other modules a gate reads a refusal from**, as exact
  files: `src/nested-agent-bypass.ts`, `src/ca-trust-store.ts` and
  `src/orchestration-mcp-tools.ts` (gate-bash's nested-agent, trusted-root and orchestration-tool
  refusals), `src/triage-gate.ts` with `src/triage-receipt.ts` and `src/release-url.ts` (the
  triage verdict and the receipts and release URLs it looks up), `src/kit-deny-rules.ts` (the deny
  rules gate-self-edit holds), `src/env-write-gate.ts` (gate-env), `src/trail-guard.ts`,
  `src/stop-switch.ts` and `src/session-limits.ts` (gate-limits). Each could be weakened by an
  agent pull request the App would approve.
