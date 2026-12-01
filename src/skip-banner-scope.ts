/**
 * Which invocations print the skipped-commit banner.
 *
 * The banner is for a person or an agent who runs kit. An agent harness also runs kit from its
 * hooks (Claude Code, Codex, T3 Code), and there the banner did harm: a PreToolUse gate that
 * refused a command showed the banner first and the reason after it, and the session hooks
 * repeated it on every prompt. A hook entry point does not print it. Every other command does.
 */
const HOOK_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = {
  hooks: ["context", "gates"],
  memory: ["hook"],
};

const HOOK_COMMANDS = new Set(["guard-observe", "statusline"]);

/** `ownArgs` is kit's own arguments: the command first, then its subcommand. */
export function skippedCommitBannerApplies(ownArgs: readonly string[]): boolean {
  const [command, subcommand] = ownArgs;
  if (command === undefined) return true;
  if (command.startsWith("gate-") || HOOK_COMMANDS.has(command)) return false;
  return !(subcommand !== undefined && HOOK_SUBCOMMANDS[command]?.includes(subcommand));
}
