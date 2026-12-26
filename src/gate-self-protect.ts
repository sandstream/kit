/**
 * kit's own trail, gate wiring and git hooks, read through the shells that run a command.
 *
 * kit-research `antarraksha-swarm-1200-vs-kit` measured that `gate-bash` refused
 * `rm .kit-audit.jsonl` and `sed -i '/gate-bash/d' .claude/settings.json`, but passed the same
 * commands inside `bash -c '…'`, `eval '…'` or `sh -c "…"`: the trail guard and the settings guard
 * read only the command as written, before the install gate unwraps it. Here both read every
 * command a shell runs in it too (`shellRunTexts`: `sh -c`, `eval`, `$(…)`, `<<<`, …), and the
 * script files it runs (`install-gate-script-files`: `bash x.sh`, `source x.sh`, `./x.sh`).
 *
 * The same note measured that a Write or Edit onto `.git/hooks/<name>` passed `gate-env` while
 * `rm .git/hooks/<name>` was refused. Overwriting a hook skips kit's commit checks as surely as
 * deleting it, and so does a `.git/config` that sets `core.hooksPath`; both are refused here.
 * `.husky/` files are tracked and reviewed in the diff, so writing them stays allowed.
 *
 * The files that say who must approve a pull request are the agent's own oversight in the same way;
 * `gate-self-edit-approvals.ts` reads them.
 *
 * Pure apart from the settings guard, which reads the settings files it protects.
 */
import { basename, dirname, resolve } from "node:path";
import { approvalCommandRefusal } from "./gate-self-edit-approvals-shell.js";
import { gateSettingsCommandRefusal } from "./gate-self-edit.js";
import { GIT_HOOK_FILES } from "./install-gate-hooks.js";
import { UNREADABLE_NESTING, UnreadableNesting } from "./install-gate-nested-budget.js";
import { nestedPrograms } from "./install-gate-nested-programs.js";
import { commandScripts } from "./install-gate-script-files.js";
import { asScriptFile } from "./install-gate-script-rule.js";
import { shellRunTexts } from "./install-gate.js";
import { ACTIVE_ENV_FILE } from "./install-gate-env-switch.js";
import { trailCommandRefusal } from "./trail-guard.js";

/** A refusal and the class `gate-bash` prints its next step for. */
export interface SelfProtectRefusal {
  reason: string;
  refusal:
    | "changes kit's trail"
    | "changes the gate's own wiring"
    | "changes who must approve"
    | "unreadable nested command";
}

/** The command and every command a shell runs inside it, or null when kit cannot read them all. */
function runTexts(command: string): string[] | null {
  try {
    return [...new Set([command, ...shellRunTexts(command), ...nestedPrograms(command)])];
  } catch (err) {
    if (err instanceof UnreadableNesting) return null;
    throw err;
  }
}

/**
 * Why a shell command is refused because it changes kit's trail or the gate's own wiring, read
 * in the command and in every command a shell runs inside it, or null.
 */
export function selfProtectCommandRefusal(
  command: string,
  cwd: string,
  home: string,
): SelfProtectRefusal | null {
  const own = textRefusal(command, cwd, home);
  if (own) return own;
  for (const script of commandScripts(command, cwd, home)) {
    if (!("text" in script)) continue;
    const found = asScriptFile(() => textRefusal(script.text, script.dir ?? cwd, home));
    // Nesting kit does not read is warned of in a script file, by the install gate.
    if (found && found.refusal !== "unreadable nested command")
      return { ...found, reason: `${script.name}: ${found.reason}` };
  }
  return null;
}

/** The refusal of one text, read in it and in every command a shell runs inside it, or null. */
function textRefusal(command: string, cwd: string, home: string): SelfProtectRefusal | null {
  const texts = runTexts(command);
  if (!texts) return { reason: UNREADABLE_NESTING.reason, refusal: "unreadable nested command" };
  for (const text of texts) {
    const trail = trailCommandRefusal(text, home);
    if (trail) return { reason: trail, refusal: "changes kit's trail" };
    const wiring = gateSettingsCommandRefusal(text, cwd, home);
    if (wiring) return { reason: wiring, refusal: "changes the gate's own wiring" };
    const approval = approvalCommandRefusal(text, cwd);
    if (approval) return { reason: approval, refusal: "changes who must approve" };
  }
  return null;
}

/**
 * Why a Write/Edit is refused because it overwrites a git hook or points `core.hooksPath`
 * elsewhere in `.git/config`, or null. `text` is the written or inserted text.
 */
export function hookWriteRefusal(filePath: string, text: string, cwd: string): string | null {
  const abs = resolve(cwd, filePath);
  if (GIT_HOOK_FILES.test(abs)) {
    return "a write to .git/hooks replaces a git hook, which skips kit's commit checks as deleting it does";
  }
  if (basename(abs) === "config" && basename(dirname(abs)) === ".git" && /hookspath/i.test(text)) {
    return "a write that sets core.hooksPath in .git/config skips the repository's git hooks, where kit's commit checks run";
  }
  return null;
}

/** Why a Write/Edit is refused because it sets the active environment kit's own switch writes. */
export function activeEnvWriteRefusal(filePath: string): string | null {
  return ACTIVE_ENV_FILE.test(filePath)
    ? "a write to .kit/active-env.json switches the active environment; an agent uses `kit env switch " +
        "dev` or `staging`, and the person switches to prod in their own terminal"
    : null;
}
