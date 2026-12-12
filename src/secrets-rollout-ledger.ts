import type { DatabaseSync } from "node:sqlite";
import { existsSync } from "node:fs";
import { getCanonicalProjectRoot } from "./memory/canonical-root.js";
import { getMemoryDbPath, openMemoryDb, openMemoryDbReadOnly } from "./memory/db.js";
import { palAdd, palDone, palList } from "./memory/pal.js";
import { revisionTransaction } from "./memory/pal-revisions.js";
import { securitySourceTag } from "./findings-track.js";
import { isReadOnlyMode } from "./read-only-mode.js";
import { loadConfig } from "./config.js";
import { resolveConfigPath } from "./cli-shared.js";
import type { SecurityCheckResult } from "./security-types.js";
import { patchFindings } from "./patch-findings.js";
import { rolloutInventory, type RolloutKey } from "./secrets-rollout-inventory.js";
import { makeCase, planRollout, rolloutCase, type RolloutCase } from "./secrets-rollout.js";

const TITLE = "Review key exposure after a patch (kit secrets rollout)";
type CaseRow = { id: string; nonce: string; record: RolloutCase };

function project() {
  const scope = getCanonicalProjectRoot();
  return { scope, tag: securitySourceTag(scope, process.cwd()) };
}

function rows(db: DatabaseSync, scope: string, tag: string): CaseRow[] {
  const cases: CaseRow[] = [];
  for (const status of ["open", "claimed", "snoozed"]) {
    for (const action of palList(db, { scope, status, readOnly: true })) {
      if (action.scope !== scope || action.title !== TITLE || action.kind !== "manual") continue;
      const record = rolloutCase.parse(JSON.parse(action.detail ?? ""));
      if (record.project !== tag) continue;
      if (!action.sync_id || action.state_conflict)
        throw new Error("Unresolved rotation task conflict.");
      cases.push({ id: action.id, nonce: action.sync_id, record });
    }
  }
  return cases;
}

async function inventory() {
  const config = await loadConfig(resolveConfigPath(), "dev");
  return rolloutInventory(config, process.cwd());
}

/** PAL's scanner rows close on a clean rescan. A manual task outlives that rescan and the worktree. */
export function saveRollout(db: DatabaseSync, scope: string, record: RolloutCase) {
  if (isReadOnlyMode()) throw new Error("Read-only mode.");
  return revisionTransaction(db, () => {
    const existing = rows(db, scope, record.project);
    const covered = new Set(
      existing.flatMap((c) => c.record.findings.map((f) => JSON.stringify(f))),
    );
    const findings = record.findings.filter((f) => !covered.has(JSON.stringify(f)));
    if (record.findings.length && !findings.length) return null;
    return palAdd(db, {
      scope,
      kind: "manual",
      title: TITLE,
      detail: JSON.stringify({ ...record, findings }),
    });
  });
}

export async function startRollout(results?: SecurityCheckResult[]) {
  if (isReadOnlyMode()) return null;
  const findings = patchFindings(results ?? []);
  if (results && !findings.length) return null;
  const keys = await inventory();
  const { scope, tag } = project();
  const db = openMemoryDb();
  try {
    return saveRollout(db, scope, makeCase(tag, findings, keys));
  } finally {
    db.close();
  }
}

function plans(cases: CaseRow[], keys: RolloutKey[]) {
  return cases.map(({ id, nonce, record }) => planRollout(id, nonce, record, keys));
}

export async function openRollouts() {
  if (!existsSync(getMemoryDbPath())) return [];
  const { scope, tag } = project();
  const keys = await inventory();
  const db = openMemoryDbReadOnly();
  try {
    return plans(rows(db, scope, tag), keys);
  } finally {
    db.close();
  }
}

/** Recheck the plan inside the write transaction, including identity and all destinations. */
export async function finishRollout(id: string, expected: string) {
  if (isReadOnlyMode()) return false;
  const { scope, tag } = project();
  const keys = await inventory();
  const db = openMemoryDb();
  try {
    return revisionTransaction(db, () => {
      const current = plans(rows(db, scope, tag), keys).find((r) => r.id === id);
      return current?.receipt.plan === expected && palDone(db, id);
    });
  } finally {
    db.close();
  }
}

export async function trackPatchExposure(results: SecurityCheckResult[], jsonMode: boolean) {
  try {
    const id = await startRollout(results);
    if (id && !jsonMode)
      console.log("Key exposure review " + id + " opened. Run kit secrets rollout.");
  } catch {
    console.error(
      "Could not track key exposure. Inspect the local ledger and run kit secrets rollout start.",
    );
  }
}
