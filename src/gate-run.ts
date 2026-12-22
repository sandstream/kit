/**
 * The slim gate entry's dispatcher (`dist/gate.js`, plan docs/plans/2026-11-26-fast-gate-startup-plan.md).
 *
 * `kit gate-bash` through `dist/cli.js` loaded about 680 modules before the gate read its stdin;
 * the gate's own work is a small part of that. This module runs the same steps `cli.ts` main()
 * runs for a gate verb, with the same functions, and imports only what a gate needs:
 *
 *   argument normalisation → usage and flag refusal → read-only flag and project policy →
 *   read-only floor → the gate handler, fail-closed (`runGateFailClosed`).
 *
 * Anything that is not a plain gate call (help, version, another verb) goes to the full CLI, so
 * the answer is the CLI's own. Any fault on the gate path denies (exit 2); it never exits 1, which
 * a PreToolUse harness reads as "allow". `gate-run.test.ts` holds the two entries to identical
 * stdout, stderr and exit code.
 */
import {
  applyReadOnlyAndPolicy,
  GATE_VERBS,
  readOnlyFloorRefused,
  usageRefused,
} from "./cli-policy.js";
import { normalizeCommandArgs } from "./command-validation.js";
import {
  cmdGateBash,
  cmdGateEgress,
  cmdGateEnv,
  cmdGateFs,
  cmdGateLimits,
  denyGateFault,
  runGateFailClosed,
} from "./commands/gate.js";
import { cmdGateMcp } from "./commands/gate-mcp.js";
import { hasFlag } from "./utils/flags.js";

const HANDLERS: Readonly<Record<string, () => Promise<boolean>>> = {
  "gate-bash": cmdGateBash,
  "gate-env": cmdGateEnv,
  "gate-egress": cmdGateEgress,
  "gate-fs": cmdGateFs,
  "gate-limits": cmdGateLimits,
  "gate-mcp": cmdGateMcp,
};

/** The gate verb this entry answers itself, or undefined when the full CLI answers (another
 *  verb, or a help or version request). */
function gateVerb(command: string | undefined, ownArgs: string[]): string | undefined {
  if (command === undefined || !Object.hasOwn(HANDLERS, command)) return undefined;
  return hasFlag(ownArgs, "--help", "-h") || hasFlag(ownArgs, "--version") ? undefined : command;
}

/** Hand the call to `cli.js` main(), with the rejection handling its own entry has. */
async function runFullCli(command: string | undefined): Promise<void> {
  try {
    const { main } = await import("./cli.js");
    await main();
  } catch (err) {
    if (command !== undefined && GATE_VERBS.has(command)) denyGateFault(command, err);
    else {
      const { reportUnexpectedCliError } = await import("./cli-error.js");
      reportUnexpectedCliError(err);
    }
  }
}

/** One gate call, as `cli.ts` main() → dispatch → runRegisteredHandler runs it. */
async function runGate(verb: string, ownArgs: string[], args: string[]): Promise<void> {
  process.argv = [...process.argv.slice(0, 2), ...args];
  if (usageRefused(ownArgs, args, verb, true)) return;
  if (!(await applyReadOnlyAndPolicy(ownArgs, verb))) return;
  // No deprecation notice and no update notice: every gate verb is "experimental" and a hook
  // entry (hook-entry.ts), so cli.ts prints neither for them.
  if (await readOnlyFloorRefused(verb)) return;
  const ok = await runGateFailClosed(verb, HANDLERS[verb]);
  process.exitCode = ok ? 0 : process.exitCode || 1;
}

/** Run `process.argv` through the slim gate path, or the full CLI when it is not a gate call. */
export async function runGateEntry(): Promise<void> {
  const { args, ownArgs, command } = normalizeCommandArgs(process.argv.slice(2));
  const verb = gateVerb(command, ownArgs);
  if (verb === undefined) return runFullCli(command);
  try {
    await runGate(verb, ownArgs, args);
  } catch (err) {
    denyGateFault(verb, err);
  }
}
