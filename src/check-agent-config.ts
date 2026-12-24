/**
 * `kit check`'s view of the agent configuration: the project and user-level agent audit.
 *
 * `kit check` never ran it, so a `SessionStart` hook running `curl … | sh` in
 * `.claude/settings.json` produced no row in `kit check --category security`, while
 * `kit agent-audit` failed on the same project (kit-research
 * `supply-chain-2026-fundamentals-vs-kit`). The worms of 2026 persisted exactly there.
 *
 * The same held for a redirected model endpoint and a code-loading variable in a settings `env`
 * block: `kit agent-audit` warned, `kit check` printed "agent-audit: no issues" (kit-research
 * `dragos-canary-prompts-vs-kit`). Both rows are part of this view now.
 *
 * The agent rule ledger's findings (new allow rules, removed deny or ask rules, unparsed rules)
 * are here too: removing kit's own deny rules changed no row of `kit check` (kit-research
 * `prismor-always-allowed-rules-vs-kit`).
 *
 * `instruction-file secrets` sits next to agent-audit: the files every harness loads as
 * instructions (AGENTS.md, CLAUDE.md, .cursorrules, GEMINI.md, Copilot's), read for keys. The
 * instruction-constraint rows read the same files for rule lines that name missing code or that
 * the working tree dropped since HEAD. `agent block liveness` reads the files `kit agent-config`
 * writes for kit's own block (src/check-agent-block.ts).
 *
 * A `.vscode/tasks.json` task that runs on folder open has rows here too (src/agent-folder-open.ts).
 *
 * T3 Code's rows (src/agent-audit-t3.ts) are here too: it starts agents in Full access by default,
 * and a repository's `t3.json` scripts run on worktree creation and settle (kit-research#241).
 */
import { homedir } from "node:os";
import type { SecurityCheckResult } from "./security-types.js";

/** Rows that read only the home directory describe the machine, the same in every worktree. */
function aboutMachine(rows: SecurityCheckResult[]): SecurityCheckResult[] {
  return rows.map((r) => ({ ...r, outsideRepository: true as const }));
}

export async function checkAgentConfig(
  root: string,
  home = homedir(),
  env: Record<string, unknown> = process.env,
): Promise<SecurityCheckResult[]> {
  const { runAgentAudit } = await import("./agent-audit.js");
  const { runFolderOpenAudit } = await import("./agent-folder-open.js");
  const { runUserAgentAudit } = await import("./agent-audit-user.js");
  const { checkMcpLoopbackToken } = await import("./check-mcp-loopback-token.js");
  const { checkPreTrusted } = await import("./check-pretrusted.js");
  const { checkWorktreeInclude } = await import("./check-worktreeinclude.js");
  const { checkGitEmail } = await import("./check-git-email.js");
  const { checkUnpublishedCommits } = await import("./check-unpublished-commits.js");
  const { checkInstructionSecrets } = await import("./check-instruction-secrets.js");
  const { checkInstructionInvisible } = await import("./check-instruction-invisible.js");
  const { checkInstructionConstraints } = await import("./check-instruction-constraints.js");
  const { checkInstructionReadLimits } = await import("./check-instruction-read-limits.js");
  const { checkAgentBlock } = await import("./check-agent-block.js");
  const { checkAgentOwner } = await import("./check-agent-owner.js");
  const { checkWorkflowHooks } = await import("./check-workflow-hooks.js");
  const { checkPlaintextCredentials } = await import("./check-plaintext-credentials.js");
  const { checkSshKeySizes } = await import("./check-ssh-key-sizes.js");
  const { userSurfaceDriftRows } = await import("./user-surface-drift.js");
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  const { runAgentPreload } = await import("./agent-preload.js");
  const { runAgentEndpoint } = await import("./agent-endpoint.js");
  const { runRuleLedger } = await import("./agent-rule-ledger.js");
  const { checkCodexHookTrust } = await import("./codex-hook-trust.js");
  const { checkAiderCommitVerify } = await import("./check-aider-commit-verify.js");
  const { runT3Audit } = await import("./agent-audit-t3.js");
  const { checkClineAutoApprove } = await import("./check-cline-auto-approve.js");
  const { unreadSurfaceRows } = await import("./agent-unread-surfaces.js");
  const { pluginAdviceRow } = await import("./agent-plugin-suggest.js");
  return [
    ...runAgentAudit(root),
    // A .vscode/tasks.json task with runOn folderOpen: the editor starts it, no gate sees it.
    ...runFolderOpenAudit(root),
    ...checkInstructionSecrets(root),
    checkInstructionInvisible(root),
    ...checkInstructionConstraints(root),
    // Instruction text past a limit the harness documents (Codex AGENTS.md chain, Claude Code).
    checkInstructionReadLimits(root),
    // kit's own block, deleted or edited in a rules file it wrote: a warning, never a failure.
    await checkAgentBlock(root),
    // Who answers for the agent workflow: [agent] owner, or CODEOWNERS over the agent config files.
    await checkAgentOwner(root),
    // The hooks the project's own workflow depends on, as [workflow] in .kit.toml names them.
    await checkWorkflowHooks(root),
    ...runUserAgentAudit(root, home, env),
    ...aboutMachine(userSurfaceDriftRows(home, env, !isReadOnlyMode())),
    ...checkMcpLoopbackToken(root),
    ...checkPreTrusted(root, home, env),
    ...checkWorktreeInclude(root),
    ...(await checkGitEmail(root)),
    // Agent work that never reaches a remote has no CI, no review and one copy.
    ...(await checkUnpublishedCommits(root)),
    ...aboutMachine(checkPlaintextCredentials(home)),
    // RSA keys under the 3072-bit floor, with or without a passphrase: a warning, not a failure.
    ...checkSshKeySizes(home),
    ...runAgentPreload(root, home, env),
    ...runAgentEndpoint(root, home, env),
    ...runRuleLedger(root, home, env, { record: !isReadOnlyMode() }).results,
    // An installed gate the agent does not run is a false green: Codex needs the user to trust it.
    ...checkCodexHookTrust(root, home, env),
    // Aider commits with --no-verify by default, past kit's git hooks.
    ...checkAiderCommitVerify(root, home, env),
    // T3 Code starts agents in Full access by default; a repo's t3.json scripts run on their own.
    ...runT3Audit(root, home, env),
    // Cline's auto-approve runs every command without asking, as Claude Code's bypassPermissions.
    ...aboutMachine(checkClineAutoApprove(home, env)),
    // Other harnesses' rule folders and user MCP configs kit does not read: named, not failed.
    ...unreadSurfaceRows(root, home, env),
    // Plugins on that the project does not use: their hooks run and their rows land here for nothing.
    pluginAdviceRow(root, home, env),
  ];
}
