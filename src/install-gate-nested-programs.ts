/**
 * Every program a command runs, each decided as if it had been typed on its own.
 *
 * The checks of `gate-bash` read the texts a shell runs inside a command, but some ways of running
 * one are looked for only in the command as typed. `echo 'git push --force' | sh` was refused, and
 * the same inside `sh -c "…"` passed; so did a variable or a loop inside `trap '…' EXIT`. Running
 * the 587 commands of `contracts/gate-bypass-ledger.tsv` in 28 ordinary wrappings found 56 refused
 * commands that some wrapping let through (kit-research `implicit-invariants-prompt-vs-kit`).
 *
 * So a command that passes is decided again for each program in it, and in those. The text taken
 * counts against `NestedBudget`: past it the gate refuses.
 *
 * A program that runs a variable nobody can read (`trap '$X' EXIT`) is not refused here: the command
 * around it often sets the variable, and doing so refused 81 harmless commands of a month's 27,616.
 */
import { withConstants } from "./install-gate-constants.js";
import { findExecCommands } from "./install-gate-find-exec.js";
import { splitHeredocs } from "./install-gate-heredoc.js";
import { copiesOf } from "./install-gate-launchers.js";
import { NestedBudget } from "./install-gate-nested-budget.js";
import type { Refusal } from "./install-gate-next-step.js";
import { quotedCommandBodies } from "./install-gate-quoted.js";
import { windowsShellBodies } from "./install-gate-shells.js";
import { substitutionBodies } from "./install-gate-substitutions.js";

/**
 * What `text` gives a shell to run: `sh -c '…'`, `eval '…'`, `cmd /c "…"`. The rest of a line after
 * a Windows shell (`WindowsBodies.plain`) stands in `text` as written and was read with it.
 */
const programsIn = (text: string): string[] => [
  ...quotedCommandBodies(text, false),
  ...windowsShellBodies(text).opened,
];

/**
 * The programs inside `command`, and inside those, each once. A `$(…)` is opened but is no program
 * of its own: `X=$(op read …)` keeps what the same command would print.
 */
export function nestedPrograms(command: string): string[] {
  const budget = new NestedBudget();
  const programs = new Set<string>();
  const open = new Set([command]);
  const spend = (into: Set<string>, text: string) => {
    if (into.has(text)) return;
    budget.spend(text.length);
    into.add(text);
  };
  // A set yields what is added while it is read, so each text is opened in turn.
  for (const text of open) {
    const { command: kept, expansions } = splitHeredocs(text);
    // The text with its variables written in is read but not opened: its bodies are among
    // `expansions`, and `PATH=$S/bin:$PATH` would make it longer each time.
    const copies = new Set(copiesOf(kept));
    for (const inner of [...expansions, ...[kept, ...copies].flatMap(programsIn)]) {
      if (inner === command) continue;
      spend(programs, inner);
      if (!copies.has(inner)) spend(open, inner);
    }
    for (const body of [kept, ...copies].flatMap(substitutionBodies)) spend(open, body);
  }
  return [...programs];
}

/** The first refusal `policy` gives a program inside `command`, or null. */
export async function insideRefusal(
  command: string,
  policy: (program: string) => Promise<Refusal | null>,
): Promise<Refusal | null> {
  for (const program of nestedPrograms(command)) {
    const text = withConstants(program);
    for (const one of [text, ...findExecCommands(text)]) {
      const found = await policy(one);
      if (found && !found.unread) return found;
    }
  }
  return null;
}
