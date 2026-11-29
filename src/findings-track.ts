/**
 * Bridge between security findings and the PAL ledger. Shared by `kit check`
 * (tracks findings each run) and `kit heal` (re-scans + confirms healing via
 * auto-close). Kept separate so neither command owns the mapping.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { relative } from "node:path";
import type { SecurityCheckResult } from "./check-security.js";
import type { SyncFinding } from "./memory/pal.js";
import { resolveLocalProjectPath } from "./memory/project.js";
import { isReadOnlyMode } from "./read-only-mode.js";

const TRACK_WARN = new Set(["secrets", "exposure", "supply-chain"]);

/** A root run reconciles legacy findings. A direct subproject run owns a separate batch. */
export function securitySourceTag(repoRoot: string, scanRoot: string): string {
  let projectPath: string;
  try {
    projectPath = execFileSync("git", ["rev-parse", "--show-prefix"], {
      cwd: scanRoot,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    })
      .trim()
      .replaceAll("\\", "/")
      .replace(/\/+$/, "");
  } catch {
    projectPath = relative(resolveLocalProjectPath(repoRoot), resolveLocalProjectPath(scanRoot));
  }
  if (!projectPath) return "sec";
  const pathId = createHash("sha256").update(projectPath).digest("hex").slice(0, 16);
  return `secsub${pathId}`;
}

/** Findings worth acting on: fails always, warns only in security-relevant
 *  categories (not every warn — avoids ledger/heal noise). */
export function actionableFindings(results: SecurityCheckResult[]): SecurityCheckResult[] {
  return results.filter(
    (r) => r.status === "fail" || (r.status === "warn" && TRACK_WARN.has(r.category)),
  );
}

/** Map a security finding to a short, actionable PAL item. `dedupKey` is stable
 *  across re-scans so the same finding maps to the same ledger row. */
export function securityFindingToSync(r: SecurityCheckResult): SyncFinding {
  const detail = [r.detail, r.suggestion ? `Fix: ${r.suggestion}` : null]
    .filter(Boolean)
    .join(" · ");
  return {
    dedupKey: `${r.category}:${r.name}`,
    title: `${r.name}: ${r.status}`,
    detail: detail || undefined,
  };
}

/**
 * Out-of-verdict advisories carried by results of ANY status — including `pass`, which
 * is where they mostly live, since an advisory that moved the verdict would make the
 * gate depend on the wall clock or on someone else's release schedule. That is exactly
 * why `actionableFindings` cannot see them: it filters on fail/warn.
 */
export function advisoryFindings(results: SecurityCheckResult[]): SyncFinding[] {
  return results
    .filter(
      (r): r is SecurityCheckResult & { advisory: NonNullable<SecurityCheckResult["advisory"]> } =>
        r.advisory !== undefined,
    ) // prettier-ignore
    .map((r) => ({
      dedupKey: r.advisory.key,
      title: r.advisory.title,
      detail: r.advisory.detail,
    }));
}

/**
 * Sync security findings into the PAL ledger (track + auto-close cleared ones).
 * Fail-open: returns the sync counts, or null if the store is unavailable —
 * tracking must never break the calling command. Read-only checks report findings
 * without opening the ledger for writes.
 *
 * `scope` is the dimensions the run actually covered (null for a full run). A run that skipped the
 * security dimension has an empty security list that says nothing about the open findings, so it
 * must not reconcile: reconciling would close every tracked finding. It returns null, like an
 * unavailable store.
 */
export async function syncSecurityFindings(
  results: SecurityCheckResult[],
  scope: readonly string[] | null = null,
): Promise<{ added: number; reopened: number; closed: string[] } | null> {
  if (isReadOnlyMode() || (scope !== null && !scope.includes("security"))) return null;
  try {
    const { openMemoryDb } = await import("./memory/db.js");
    const { palSyncFindings, palPrune } = await import("./memory/pal.js");
    const { getCurrentProjectRoot } = await import("./memory/project.js");
    const { getCanonicalProjectRoot } = await import("./memory/canonical-root.js");
    // Scope by the ABSOLUTE project root, not its basename: two different repos
    // that happen to share a directory name (e.g. ~/work/api and ~/scratch/api)
    // must not reconcile into each other's findings.
    const scope = getCurrentProjectRoot();
    const db = openMemoryDb();
    try {
      const sourceTag = securitySourceTag(scope, process.cwd());
      const r = palSyncFindings(
        db,
        sourceTag,
        actionableFindings(results).map(securityFindingToSync),
        { scope },
      );
      // Advisories reconcile under their OWN source tag. palSyncFindings closes every
      // row of its tag that is absent from the batch, so folding advisories into "sec"
      // would make each sync close the other's items on every run.
      // An advisory is about the machine and its tools (catalog age, tool versions), not the
      // code, so every worktree of a repo shares one scope: the main checkout. Code findings
      // above stay per worktree, since one worktree's clean scan must not close another's.
      const a = palSyncFindings(db, "adv", advisoryFindings(results), {
        scope: getCanonicalProjectRoot(),
      });
      // Findings of folders that no longer exist (scratch dirs, removed worktrees) cannot be
      // fixed or re-scanned, so they would stay open forever. Reaping here means no one has to
      // remember `kit memory pal prune`. It closes findings only, never plans or bug reports.
      palPrune(db);
      return {
        added: r.added + a.added,
        reopened: r.reopened + a.reopened,
        closed: [...r.closed, ...a.closed],
      };
    } finally {
      db.close();
    }
  } catch {
    return null;
  }
}
