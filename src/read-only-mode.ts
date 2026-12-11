/**
 * Per-session read-only mode.
 *
 * When kit is invoked with `--read-only` (or `.kit.toml [policy]
 * .default_mode = "read-only"`), every write-capable code path refuses
 * the mutation and audit-logs the refusal. The set of guarded operations
 * includes: vault writes, env-var sets, hook installs, elevation grants,
 * and every plugin's create/update/delete surface.
 *
 * Implementation choice: a single env var `KIT_READ_ONLY=1` is the
 * source of truth so plugins running in the same process tree honor the
 * flag without explicit coupling to a TypeScript module.
 */

import { appendAuditEventDirect } from "./audit.js";
import { envTruthy } from "./utils/flags.js";

const READ_ONLY_ENV = "KIT_READ_ONLY";

/**
 * The one thing read-only mode still writes, as the banner states it. A refusal is kit's own
 * evidence, so it is kept: `.kit-audit.jsonl` (and its lock) in the project, and the audit
 * anchor (`audit-anchor.json`, its lock, `audit-anchor.key`) under `~/.kit`. Every other write
 * (the memory store, the device id, caches, hint markers, run details) is skipped.
 * `src/read-only-check-writes.test.ts` runs `kit check --read-only` and holds this sentence true.
 */
export const READ_ONLY_STILL_WRITES =
  "kit writes only its own audit log (.kit-audit.jsonl and ~/.kit/audit-anchor.*)";

/**
 * Returns true when the active process should refuse mutating operations.
 * Honors:
 *   1. Explicit `--read-only` flag (parsed by main(), sets env var)
 *   2. `KIT_READ_ONLY=1` env var (for nested invocations)
 *   3. `.kit.toml [policy].default_mode = "read-only"` (read at boot)
 */
export function isReadOnlyMode(): boolean {
  return envTruthy(process.env[READ_ONLY_ENV]);
}

/**
 * Activates read-only mode for this process and any child processes.
 * Idempotent. Changes process state only; audit files and anchors stay unchanged.
 * Called from main() after argv parsing or from the `.kit.toml` policy loader.
 */
export function activateReadOnlyMode(source: "flag" | "env" | "policy"): void {
  if (isReadOnlyMode()) return;
  process.env[READ_ONLY_ENV] = "1";
  process.stderr.write(
    `[kit] read-only mode active (source: ${source}) — other writes are refused; ${READ_ONLY_STILL_WRITES}.\n`,
  );
}

/**
 * Refuses a mutating operation. Returns a structured result that callers
 * forward; also appends an audit-log entry. Never throws — callers handle
 * the {ok: false} branch and surface the reason to the user.
 *
 * Pattern:
 *   if (isReadOnlyMode()) {
 *     const refusal = await refuseWrite("rotate-jwt", { vault: "supabase" });
 *     return { ok: false, detail: refusal.reason };
 *   }
 */
export async function refuseWrite(
  operation: string,
  metadata: Record<string, unknown> = {},
  opts: { cwd?: string } = {},
): Promise<{ ok: false; reason: string }> {
  const reason = `read-only mode active — refusing "${operation}"`;
  // A refusal is evidence, and evidence belongs to the project the write was aimed at. Callers
  // that know their target pass it; the eleven that operate on the process's own tree pass
  // nothing and behave exactly as before.
  await appendAuditEventDirect(
    {
      operation: "read-only-mode-refusal",
      environment: process.env.NODE_ENV ?? "unknown",
      success: false,
      metadata: { refused_operation: operation, ...metadata },
    },
    { cwd: opts.cwd },
  );
  return { ok: false, reason };
}

/**
 * Test-only: reset env var so tests can exercise both modes.
 */
export function _resetReadOnlyModeForTests(): void {
  delete process.env[READ_ONLY_ENV];
}
