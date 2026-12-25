/**
 * The agent settings that hold for every session on the computer: Claude Code's managed settings and
 * Codex's system folder.
 *
 * An agent could not change `~/.claude/settings.json`, but `sudo tee
 * /etc/claude-code/managed-settings.json` passed (kit-research `t3os-vs-kit`), and `disableAllHooks`
 * there turns every kit gate off. The folder usually needs a password; where `sudo` asks for none, or
 * the agent runs as root, nothing else stood in the way. A person or an administrator changes them,
 * so any write is refused, whether or not a kit gate is wired. Reading them passes.
 *
 * The folders, on every platform (a command may be written for another one):
 *   - Claude Code: `/etc/claude-code`, `/Library/Application Support/ClaudeCode`,
 *     `C:\Program Files\ClaudeCode` (`claudeManagedDir`, src/agent-rule-sources.ts);
 *   - Codex: `/etc/codex`.
 *
 * Not refused: the same folder names inside a project (`image/root/etc/claude-code`). Pure.
 */
const FOLDERS = String.raw`(?<![\w.~}-])(?:[\\/]private)?[\\/]etc[\\/](?:claude-code|codex)|Application\\?\s+Support[\\/]ClaudeCode|Program\s+Files[\\/]ClaudeCode`;
/** One of the folders, or a file in it, anywhere in a command. */
const NAMED = new RegExp(String.raw`(?:${FOLDERS})(?![\w-])`, "i");
/** The same as the target of a redirection, where an escaped space splits the word. */
const INTO = new RegExp(
  String.raw`>{1,2}\|?\s*["']?(?:[A-Z]:[\\/]|[\\/]Library[\\/])?(?:${FOLDERS})(?![\w-])`,
  "i",
);

const REFUSAL =
  "changes the agent settings that hold for every session on this computer, where one line turns kit's gates off; a person changes them, not the agent";

/** Why a shell command is refused; `writes` says whether it changes a file whose name matches. */
export function systemSettingsCommandRefusal(
  command: string,
  writes: (command: string, name: RegExp) => boolean,
): string | null {
  if (!NAMED.test(command)) return null;
  return INTO.test(command) || writes(command, NAMED) ? `the command ${REFUSAL}` : null;
}

/** Why a file write is refused, or null when it lands elsewhere. */
export function systemSettingsWriteRefusal(path: string): string | null {
  return NAMED.test(path) ? `the write ${REFUSAL}` : null;
}
