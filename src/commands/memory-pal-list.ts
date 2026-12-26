import { existsSync } from "node:fs";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";
import { isReadOnlyMode } from "../read-only-mode.js";
import { getMemoryDbPath, openMemoryDb, openMemoryDbReadOnly } from "../memory/db.js";
import { getCurrentProjectRoot } from "../memory/project.js";
import { getCanonicalProjectRoot } from "../memory/canonical-root.js";
import { scanPlanFiles, syncPlanFiles } from "../memory/plan-track.js";
import { palList, pendingActionOrigin, type PendingAction } from "../memory/pal.js";
import { sanitizeForPrompt } from "../memory/injection.js";
import { countWaiting } from "../waiting.js";
import { palByPriority } from "../memory/pal-priority.js";

function openListDb(): { db: ReturnType<typeof openMemoryDb>; readOnly: boolean } | null {
  if (!existsSync(getMemoryDbPath())) {
    const scan = isReadOnlyMode() ? null : scanPlanFiles(getCanonicalProjectRoot());
    if (scan?.issues.length)
      console.error(`kit: plan scan incomplete (${scan.issues.join("; ")}); PAL was not changed`);
    const needsStore = scan?.issues.length === 0 && scan.plans.some((p) => p.state !== "complete");
    if (!needsStore) return null;
  }
  const readOnly = isReadOnlyMode();
  try {
    return { db: readOnly ? openMemoryDbReadOnly() : openMemoryDb(), readOnly };
  } catch (err) {
    if (readOnly) throw err;
    return { db: openMemoryDbReadOnly(), readOnly: true };
  }
}

/** Above the open list: sessions that wait for the person now (src/waiting.ts). */
function printWaiting(status: string): void {
  const waiting = status === "open" ? countWaiting() : 0;
  if (waiting > 0)
    console.log(`${c.bold}${waiting}${c.reset} agent session(s) wait for your answer: kit waiting`);
}

function renderItems(
  items: PendingAction[],
  status: string,
  jsonMode: boolean,
  total = items.length,
): boolean {
  if (jsonMode) {
    console.log(JSON.stringify(items));
    return true;
  }
  printWaiting(status);
  if (!items.length) {
    console.log(`${c.dim}no ${status} action items${c.reset}`);
    return true;
  }
  const shown = total > items.length ? `, the first ${items.length} by priority` : "";
  console.log(`${c.bold}${total}${c.reset} ${status} action item(s)${shown}:`);
  for (const p of items) {
    const tag = p.kind === "auto" ? ` ${c.dim}· auto${c.reset}` : "";
    const scopeText = p.scope ? ` ${c.dim}[${p.scope}]${c.reset}` : "";
    console.log(`  ${c.bold}${p.id}${c.reset}  ${p.title}${scopeText}${tag}`);
    const origin = sanitizeForPrompt(pendingActionOrigin(p)).text.replace(/\s+/g, " ");
    if (origin) console.log(`    ${c.dim}${origin}${c.reset}`);
    if (p.status === "claimed") {
      const identity = p.claim_owner;
      const owner = sanitizeForPrompt(
        identity
          ? `${p.claimed_by ?? identity.harness}; device=${identity.device}; harness=${identity.harness}; session=${identity.session}`
          : `${p.claimed_by ?? "unknown"}; unknown legacy session; explicit takeover required`,
      ).text.replace(/\s+/g, " ");
      console.log(`    ${c.dim}claimed by ${owner}${c.reset}`);
    }
  }
  return true;
}

/** `--limit <n>`: a whole number of at least 1, or undefined when absent. A usage error otherwise. */
function listLimit(): number | undefined {
  const raw = flagValue(process.argv, "--limit");
  if (raw === undefined && !hasFlag(process.argv, "--limit")) return undefined;
  if (raw === undefined || !/^[1-9][0-9]{0,6}$/.test(raw))
    throw Object.assign(new Error("Invalid --limit; expected a whole number of at least 1."), {
      code: "KIT_USAGE_ERROR",
    });
  return Number(raw);
}

/**
 * List PAL items. With `--limit`, only the first `limit` items in priority order are printed
 * (memory/pal-priority.ts), so a reader gets the items that matter most and a bounded output; the
 * text form still states the total, and `kit statusline --json` reports it as `pal`.
 */
export function memPalList(status: string, jsonMode: boolean): boolean {
  const limit = listLimit();
  const opened = openListDb();
  if (!opened) return renderItems([], status, jsonMode);
  const { db, readOnly } = opened;
  try {
    if (!readOnly) {
      const plans = syncPlanFiles(db, getCanonicalProjectRoot());
      if (plans.issues.length)
        console.error(
          `kit: plan scan incomplete (${plans.issues.join("; ")}); PAL was not changed`,
        );
    }
    const scope = hasFlag(process.argv, "--global") ? undefined : getCurrentProjectRoot();
    const items = palList(db, {
      status,
      scope,
      allDevices: hasFlag(process.argv, "--all"),
      conflictsOnly: hasFlag(process.argv, "--conflicts"),
      readOnly,
    });
    if (limit === undefined) return renderItems(items, status, jsonMode);
    const first = palByPriority(items, scope).slice(0, limit);
    return renderItems(first, status, jsonMode, items.length);
  } finally {
    db.close();
  }
}
