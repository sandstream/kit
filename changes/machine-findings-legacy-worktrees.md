### Fixed

- **Close machine-finding copies left in other worktrees.** Before machine findings had one scope,
  each worktree filed its own copy under the code tag, and a copy closed only when a check ran in
  that same worktree. A check now closes the copy of each machine finding it reports in every
  registered worktree of the repository, and classifies T3 Code runtime mode, plaintext credentials
  in the home directory, user-level agent file drift, and Cline auto-approve as machine findings.
