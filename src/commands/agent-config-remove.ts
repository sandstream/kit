/** `kit agent-config --remove`, asked of a person; `src/agent-config-remove.ts` does the work. */
import { removeAgentConfig } from "../agent-config-remove.js";
import { detectAgentSession } from "../agent-session.js";
import { appendAuditEventDirect } from "../audit.js";
import { isNonInteractive } from "../environment.js";
import { isReadOnlyMode } from "../read-only-mode.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { promptConfirm } from "../utils/prompt.js";

/** Why `--remove` does not run here, or null: a person at a terminal decides it, never the agent. */
function removeRefusal(): string | null {
  const other = ["--user", "--plan", "--apply"].find((flag) => hasFlag(process.argv, flag));
  if (other) return `${other} does not go with --remove, which is for this checkout only`;
  const session = detectAgentSession(process.env);
  if (session) return `a ${session} session may not take out the gates that hold it`;
  if (isReadOnlyMode()) return "read-only mode";
  if (isNonInteractive() || !process.stdin.isTTY)
    return "it asks a person, and there is no terminal";
  return null;
}

/** `kit agent-config --remove`: takes out what agent-config wrote in this checkout. */
export async function cmdAgentConfigRemove(): Promise<boolean> {
  const refused = removeRefusal();
  if (refused) {
    console.error(
      `kit agent-config --remove: not done: ${refused}. Run it yourself in a terminal.`,
    );
    return false;
  }
  const yes = await promptConfirm(
    "Take kit's gates, rules and permission lines out of this checkout? Agents then run without them. [y/N] ",
    60_000,
    false,
  );
  if (!yes) {
    console.log("Nothing changed.");
    return true;
  }
  const result = await removeAgentConfig(process.cwd());
  await appendAuditEventDirect({
    operation: "agent-config-remove",
    environment: "local",
    success: true,
    metadata: { files: result.filter((r) => !r.left).map((r) => r.file) },
  });
  for (const { file, what, left } of result)
    console.log(
      `  ${left ? `${c.yellow}!${c.reset} left` : `${c.green}✓${c.reset}`} ${file}: ${what}`,
    );
  if (result.length === 0) console.log("  nothing of kit's was found here");
  console.log(
    `\nRestart the agent. Still there: .kit.toml, the audit log, commit hooks (${c.bold}kit hooks uninstall${c.reset}), ` +
      `memory hooks in your home folder (${c.bold}kit memory uninstall${c.reset}) and kit itself (npm rm -g sandstream-kit).`,
  );
  return !result.some((r) => r.left);
}
