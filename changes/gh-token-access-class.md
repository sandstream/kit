### Added

- **`gate-bash` refuses GitHub access changes made with the session's token.** A non-GET `gh api`
  request to branch protection, rulesets, `collaborators/<user>`, deploy keys, `user/keys`,
  `teams/<team>/repos/…` or organization members, a repository `PATCH` of visibility, the default
  branch or security settings, `gh repo edit --visibility` (and `--default-branch` and the security
  flags), `gh repo deploy-key add|delete` and `gh ssh-key add|delete` passed with exit 0; now the
  refusal names the change and asks the agent to hand it to the person, as for `gh pr merge`. GET
  requests on the same paths still pass. Found by kit-research
  `ncsc-se-ai-assisted-attacks-vs-kit`; decision-sweep-2026-12-04 item 1.8.
