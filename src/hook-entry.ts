/**
 * The commands an agent harness (Claude Code, Codex, T3 Code) runs from its hooks.
 *
 * kit's own notices, the skipped-commit banner and the update notice, are for a person or an
 * agent who runs kit. In a hook they did harm: a PreToolUse gate that refused a command showed
 * the banner first and the reason after it, and every session start showed the update notice
 * once per kit hook. A hook entry point prints neither. Every other command does.
 */
const HOOK_SUBCOMMANDS: Readonly<Record<string, readonly string[]>> = {
  hooks: ["context", "gates"],
  memory: ["hook"],
};

const HOOK_COMMANDS = new Set(["guard-observe", "statusline"]);

/** `ownArgs` is kit's own arguments: the command first, then its subcommand. */
export function isAgentHookEntry(ownArgs: readonly string[]): boolean {
  const [command, subcommand] = ownArgs;
  if (command === undefined) return false;
  if (command.startsWith("gate-") || HOOK_COMMANDS.has(command)) return true;
  return subcommand !== undefined && (HOOK_SUBCOMMANDS[command]?.includes(subcommand) ?? false);
}
