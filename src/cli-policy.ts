/**
 * The steps every command passes before its handler runs: the read-only flag, the project policy
 * and the read-only floor. `cli.ts` runs them for every verb, and the slim gate entry (`gate.ts`)
 * runs the same functions for the PreToolUse gates, so a gate decides the same way through either
 * entry. Kept free of static imports beyond utilities: the gate entry must start without loading
 * the configuration schema (`config.js`, which pulls in zod) when there is no `.kit.toml`.
 */
import { statSync } from "node:fs";
import type { kitConfig } from "./config.js";
import { resolveConfigPath } from "./cli-shared.js";
import { commandUsageError, rejectCommandFlags } from "./command-validation.js";
import { c } from "./utils/colors.js";
import { envTruthy, hasFlag, readOnlyFlag } from "./utils/flags.js";

// PreToolUse deny gates: an internal fault in one must DENY (exit 2), never fall through to the
// generic exit-1 path (non-blocking → the op would proceed). Dispatched via runGateFailClosed.
export const GATE_VERBS: ReadonlySet<string> = new Set([
  "gate-bash",
  "gate-env",
  "gate-egress",
  "gate-fs",
  "gate-limits",
  "gate-mcp",
]);

/**
 * Usage errors and undeclared flags, refused before policy loads. Returns true when refused: the
 * exit code is already set (2 for a usage error and for a gate verb, so the refusal blocks).
 */
export function usageRefused(
  ownArgs: string[],
  args: string[],
  flagCommand: string,
  registered: boolean,
): boolean {
  const usageError = commandUsageError(ownArgs, args);
  if (usageError) {
    if (hasFlag(ownArgs, "--json")) console.log(JSON.stringify({ ok: false, error: usageError }));
    console.error(usageError);
    process.exitCode = 2;
    return true;
  }
  if (registered && rejectCommandFlags(flagCommand)) {
    process.exitCode = GATE_VERBS.has(flagCommand) ? 2 : 1;
    return true;
  }
  return false;
}

/** Refuse before a handler runs. A gate verb exits 2, so the refusal blocks the guarded operation. */
function refuseBeforeDispatch(message: string, ownArgs: string[], flagCommand: string): void {
  if (hasFlag(ownArgs, "--json")) console.log(JSON.stringify({ ok: false, error: message }));
  console.error(message);
  process.exitCode = GATE_VERBS.has(flagCommand) ? 2 : 1;
}

/** True only when nothing is at `path`. Any other stat failure is left to the real read. */
function configAbsent(path: string): boolean {
  try {
    return statSync(path, { throwIfNoEntry: false }) === undefined;
  } catch {
    return false;
  }
}

/** A missing configuration file gives no config. An unreadable or invalid file is reported as invalid. */
async function loadPolicyConfig(): Promise<{ invalid: boolean; config?: kitConfig }> {
  const path = resolveConfigPath();
  // Same answer loadConfig gives for a missing file (ENOENT below), without loading the schema.
  if (configAbsent(path)) return { invalid: false };
  try {
    const { loadConfig } = await import("./config.js");
    return { invalid: false, config: await loadConfig(path) };
  } catch (error) {
    const absent = error instanceof Error && "code" in error && error.code === "ENOENT";
    return { invalid: !absent };
  }
}

/** `[policy]` from the configuration: its environment, and read-only when it says so. */
async function applyPolicy(cfgForPolicy: kitConfig | undefined): Promise<void> {
  if (!cfgForPolicy?.policy) return;
  // Both policy env vars in one call: the hash (which policy is in force) and the resolved deny
  // list the `kit-plugin-*` packages read, since they are standalone zero-dep packages kit-core
  // never calls and the environment is the only channel that reaches them. See `installPolicyEnv`.
  const { installPolicyEnv } = await import("./policy-gate.js");
  await installPolicyEnv(cfgForPolicy.policy);
  // Forces read-only regardless of KIT_READ_ONLY's value (a "0" must not defeat policy);
  // activateReadOnlyMode() itself no-ops when read-only is already active, so the only
  // way to skip it is for read-only to already be on (RO-2: this used to skip on any
  // KIT_READ_ONLY string, including "0" and "false").
  if (cfgForPolicy.policy.default_mode === "read-only") {
    const { activateReadOnlyMode } = await import("./read-only-mode.js");
    activateReadOnlyMode("policy");
  }
}

/**
 * Read-only flag, project policy and their environment. Returns false when main must stop:
 * the exit code is already set. Invalid configuration must not disable policy for handlers
 * that do not reload it.
 */
export async function applyReadOnlyAndPolicy(
  ownArgs: string[],
  flagCommand: string,
): Promise<boolean> {
  // Activate read-only mode early so subsequent code paths see the env var.
  // Honored gates: writeSecretToBackend, grantElevation, installHooks, and
  // every kit-plugin write surface (vercel env-set, github secret-put,
  // stripe webhook-create, etc).
  const readOnly = readOnlyFlag(ownArgs);
  if (readOnly.kind === "invalid") {
    console.error(
      `${c.red}invalid value for ${readOnly.flag}: "${readOnly.value}" (expected no value, or a truthy value: 1, true, yes, on)${c.reset}`,
    );
    process.exitCode = 2;
    return false;
  }

  const loaded = await loadPolicyConfig();
  if (loaded.invalid) {
    refuseBeforeDispatch(
      "Could not read or validate project configuration. Check .kit.toml.",
      ownArgs,
      flagCommand,
    );
    return false;
  }

  if (readOnly.kind === "active") {
    const { activateReadOnlyMode } = await import("./read-only-mode.js");
    activateReadOnlyMode("flag");
  } else if (envTruthy(process.env.KIT_READ_ONLY)) {
    const { activateReadOnlyMode } = await import("./read-only-mode.js");
    activateReadOnlyMode("env");
  }

  // Compute + export KIT_POLICY_HASH (policy identity, for classifiers / agents reading the env)
  // and KIT_POLICY_DENY (the resolved refusals, for the plugin packages). Also honors
  // `[policy].default_mode = "read-only"` as a third source for the read-only gate above.
  try {
    await applyPolicy(loaded.config);
  } catch {
    refuseBeforeDispatch(
      "Could not initialize project policy. No command was run.",
      ownArgs,
      flagCommand,
    );
    return false;
  }
  return true;
}

/**
 * READ-ONLY FLOOR. The 11 in-module guards are honest but were not exhaustive: a sweep
 * over the claim "read-only mode refuses every mutation" found `identity init` minting a
 * private key, `policy init` creating the policy doc, `check-gitignore --fix` rewriting
 * .gitignore and `upgrade` rewriting both lock files, all exit 0, none audited. The
 * defect was that nothing ENUMERATED the write surface, so refusing here, once, from a
 * declared table is what makes the claim checkable (see read-only-surface.ts).
 * Returns true when it refused: the exit code is already set.
 */
export async function readOnlyFloorRefused(resolved: string): Promise<boolean> {
  const { isReadOnlyMode } = await import("./read-only-mode.js");
  if (!isReadOnlyMode()) return false;
  const { matchWriteSurface } = await import("./read-only-surface.js");
  const mutation = matchWriteSurface(process.argv);
  if (!mutation) return false;
  const { refuseWrite } = await import("./read-only-mode.js");
  const refusal = await refuseWrite(mutation.operation, { command: resolved });
  console.error(`${c.red}✗ ${refusal.reason}${c.reset}`);
  process.exitCode = 1;
  return true;
}
