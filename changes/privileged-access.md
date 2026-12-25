### Added

- **`kit access` says who and what has privileged access**, from what kit can read on this machine and in
  this repository: agents that act without asking, MCP servers with a credential, a live approval,
  workflow jobs with secrets or write tokens, and with `--github` the repository's admins. It prints names
  only and always ends with what it did not read, such as cloud accounts (`src/access-report.ts`).
- **`kit agent-audit` warns on an MCP server with its confirmations off**: Keeper's batch mode, `"trust":
  true` in Gemini CLI, and a filled `autoApprove` or `alwaysAllow` list (`src/mcp-confirmations.ts`).

### Security

- **`kit gate-bash` refuses to print a vault secret to the agent.** `op read`, `vault kv get`, `ksm secret
  get --unmask`, `aws secretsmanager get-secret-value` and the like passed, while `gh auth token` was
  refused. What decides is where the value goes: a pipe into a program that uses it, a variable for one
  command, a file and `op run --` still pass (`src/install-gate-vault-reads.ts`). A program that prints
  what it is given, and a value read back from a file, are not seen.

### Fixed

- **`kit triage` no longer warns on "npx not found".** The word after `npx` in a sentence was read as a
  package, and so was advice in a `.csv` table. The table is now a fact, as `.txt` and `.tsv` are.
