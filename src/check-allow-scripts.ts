import { resolve } from "node:path";
import { manifestFindingSources } from "./check-finding-evidence.js";
import { readGrantTriageLedger, type TriageLogRow } from "./check-grant-triage-ledger.js";
import {
  scannerEvidence,
  scannerObject,
  scannerRecord,
  type ScannerGap,
} from "./check-scanner-evidence.js";
import type { SecurityCheckResult } from "./check-security.js";
import { exactNpmVersion } from "./incoming-trust/npm-artifact.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { ruleForCheck } from "./rules/catalog.js";
import { TRIAGE_MAX_AGE_DAYS } from "./triage-receipt.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";
import { redactSecrets } from "./utils/redactSecrets.js";

export type { TriageLogRow } from "./check-grant-triage-ledger.js";

/**
 * npm does not run a dependency's `preinstall`/`install`/`postinstall`/`prepare` unless
 * package.json's `allowScripts` names it, so that field IS the record of which dependencies
 * were granted install-time code execution. Shapes measured on npm 11.19.0 — the docs
 * describe `{pkg: "1.2.3"}`, the client writes the version into the KEY:
 *
 *   npm install-scripts approve esbuild                          -> {"esbuild@0.28.1": true}
 *   npm install-scripts approve esbuild --no-allow-scripts-pin   -> {"esbuild": true}
 *   npm install-scripts deny esbuild                             -> {"esbuild": false}
 *
 * A grant is only as good as the review behind it, and two shapes outlive their review: a
 * bare-name key also covers the release nobody has seen yet, and a grant left behind after
 * the dependency is dropped is a standing permission for a name an attacker can
 * re-introduce (`npm install-scripts prune` is what clears those). Pure; exported for tests.
 */
export interface AllowScriptsAudit {
  /** Keys pinned to one exact version — the reviewed shape. */
  pinned: string[];
  /** Bare-name or range keys: admit versions nobody reviewed. */
  unpinned: string[];
  /** Granted, but no longer a declared dependency. */
  stale: string[];
  /** Explicit `false` — a denial, not a grant (npm keeps denials winning). */
  denied: string[];
  /** A fixed diagnostic for malformed entries or fields. Other entries can still be usable. */
  shapeError?: string;
}

const ALLOW_SCRIPTS_SHAPE =
  "npm writes an object mapping `<pkg>` or `<pkg>@<spec>` to true (granted) or false (denied)";

/** Split an allowScripts key into package name + version spec. The spec is whatever follows
 *  the LAST `@`, so a scoped name (`@scope/pkg`) survives with no spec at all. */
function splitAllowScriptsKey(key: string): { name: string; spec: string } {
  const at = key.lastIndexOf("@");
  if (at <= 0) return { name: key, spec: "" };
  return { name: key.slice(0, at), spec: key.slice(at + 1) };
}

function supportedGrant(key: string, name: string, value: unknown): boolean {
  return (
    key.length <= 1024 &&
    !/\p{C}/u.test(key) &&
    packageName(name) &&
    (typeof value === "boolean" || typeof value === "string")
  );
}

export function auditAllowScripts(
  field: unknown,
  declared: Set<string>,
  declarationsComplete = true,
): AllowScriptsAudit {
  const out: AllowScriptsAudit = { pinned: [], unpinned: [], stale: [], denied: [] };
  if (Array.isArray(field)) {
    out.shapeError = `allowScripts is an array — ${ALLOW_SCRIPTS_SHAPE}`;
    return out;
  }
  if (!scannerRecord(field)) {
    out.shapeError = `allowScripts is a ${typeof field} — ${ALLOW_SCRIPTS_SHAPE}`;
    return out;
  }
  for (const [key, value] of Object.entries(field)) {
    const { name, spec } = splitAllowScriptsKey(key);
    // npm documentation also describes a string accepted in place of true.
    if (!supportedGrant(key, name, value)) {
      out.shapeError = `allowScripts contains an unsupported entry. ${ALLOW_SCRIPTS_SHAPE}`;
      continue;
    }
    if (value === false) {
      out.denied.push(key);
      continue;
    }
    if (declarationsComplete && !declared.has(name)) {
      out.stale.push(key);
      continue;
    }
    if (exactNpmVersion(spec)) out.pinned.push(key);
    else out.unpinned.push(key);
  }
  return out;
}

/** Did anything ever evaluate the package we granted install-script execution to?
 *
 * The allowScripts audit can only see the SHAPE of a grant. This asks the question that
 * shape cannot answer: an unpinned grant for a package kit triaged yesterday is a different
 * risk from a pinned grant for a package nothing has ever looked at.
 *
 * `ledger === null` means the log does not exist — most repos have never run `kit triage` —
 * and is reported as "the cross-check did not run", never as "nothing was triaged". A
 * confident finding built on an absent file is exactly the failure mode this codebase keeps
 * finding in itself. Pure; exported for tests.
 */
export interface TriageCoverage {
  /** Granted, with no matching triage entry at all. */
  untriaged: string[];
  /** Granted and triaged, but every entry is older than the freshness window. */
  stale: string[];
  /** No ledger to consult — the cross-check could not run. */
  ledgerMissing?: boolean;
}

export function grantsTriageCoverage(
  grantKeys: string[],
  ledger: TriageLogRow[] | null,
  now: number,
  maxAgeDays: number = TRIAGE_MAX_AGE_DAYS,
): TriageCoverage {
  if (ledger === null) return { untriaged: [], stale: [], ledgerMissing: true };
  const cutoff = now - maxAgeDays * 86_400_000;
  // The ledger records `rest` from an `npm:<rest>` ref, so an entry may carry a version
  // while the grant key does not (or the reverse). Identity is the NAME.
  const latest = new Map<string, number>();
  for (const { type, target, timestamp } of ledger) {
    if (type !== "npm") continue;
    const { name } = splitAllowScriptsKey(target);
    const at = Date.parse(timestamp);
    if (Number.isFinite(at) && at > (latest.get(name) ?? -Infinity)) latest.set(name, at);
  }
  const out: TriageCoverage = { untriaged: [], stale: [] };
  for (const key of grantKeys) {
    const { name } = splitAllowScriptsKey(key);
    const at = latest.get(name);
    if (at === undefined) out.untriaged.push(key);
    else if (at < cutoff) out.stale.push(key);
  }
  return out;
}

function observeGrantTriage(
  root: string,
  grants: string[],
): { coverage: TriageCoverage; gap?: ScannerGap } {
  if (!grants.length) return { coverage: { untriaged: [], stale: [] } };
  const now = Date.now();
  const { rows, gap } = readGrantTriageLedger(root, now);
  if (gap) return { coverage: { untriaged: [], stale: [] }, gap };
  return { coverage: grantsTriageCoverage(grants, rows, now) };
}

function grantLabels(keys: readonly string[]): string {
  return keys
    .map((key) => {
      const { name, spec } = splitAllowScriptsKey(key);
      return redactSecrets(/^[\w.*~^=<>|+ -]*$/.test(spec) ? key : name);
    })
    .join(", ");
}

function scriptGrantProblems(audit: AllowScriptsAudit, coverage: TriageCoverage) {
  const problems = [
    {
      keys: coverage.untriaged,
      pattern: "npm-script-grant-untriaged",
      detail: `${coverage.untriaged.length} grant(s) never triaged: ${grantLabels(coverage.untriaged)}. No triage evaluated these packages`,
    },
    {
      keys: coverage.stale,
      pattern: "npm-script-grant-stale-triage",
      detail: `${coverage.stale.length} grant(s) whose triage is older than ${TRIAGE_MAX_AGE_DAYS} days: ${grantLabels(coverage.stale)}`,
    },
    {
      keys: audit.unpinned,
      pattern: "npm-script-grant-unpinned",
      detail: `${audit.unpinned.length} unpinned grant(s): ${grantLabels(audit.unpinned)}. The grants cover unreviewed releases`,
    },
    {
      keys: audit.stale,
      pattern: "npm-script-grant-stale",
      detail: `${audit.stale.length} stale grant(s): ${grantLabels(audit.stale)}. The packages are no longer declared dependencies`,
    },
  ];
  return problems
    .filter(({ keys }) => keys.length)
    .map((problem) => ({
      ...problem,
      section: "allowScripts",
    }));
}

const GRANT_CHECK = "install-script grants";
const base = {
  category: "supply-chain",
  name: GRANT_CHECK,
  rule: ruleForCheck(GRANT_CHECK),
} as const;
const malformedManifest =
  "package.json is malformed. Its install-script grants could not be checked";
const duplicateManifest = "package.json contains duplicate JSON keys";

type AllowScriptsInput =
  | { status: "read"; text: string; doc: Record<string, unknown>; duplicate: boolean }
  | { status: "missing" }
  | { status: "unavailable" | "malformed"; reason: string };

function readAllowScripts(root: string): AllowScriptsInput {
  let bytes: Buffer | null;
  try {
    bytes = readRegularFileBytesIfPresent(resolve(root, "package.json"));
  } catch {
    return { status: "unavailable", reason: "package.json could not be read safely" };
  }
  if (!bytes) return { status: "missing" };
  const parsed = parseJsonObject(bytes, bytes.length);
  const text = bytes.toString("utf8").replace(/^\uFEFF/, "");
  if ("value" in parsed) return { status: "read", text, doc: parsed.value, duplicate: false };
  if (parsed.issues.every(({ code }) => code === "duplicate-json-key")) {
    const doc = scannerObject(text);
    // Effective duplicate keys can still supply known findings, without a complete verdict.
    if (doc) return { status: "read", text, doc, duplicate: true };
  }
  return { status: "malformed", reason: malformedManifest };
}

function declaredPackages(doc: Record<string, unknown>) {
  const names = new Set<string>();
  let incomplete = false;
  for (const map of [doc.dependencies, doc.devDependencies, doc.optionalDependencies]) {
    if (map === undefined) continue;
    if (!scannerRecord(map)) {
      incomplete = true;
      continue;
    }
    for (const [name, spec] of Object.entries(map)) {
      if (packageName(name) && typeof spec === "string") names.add(name);
      else incomplete = true;
    }
  }
  return { names, incomplete };
}

function grantGap(
  audit: AllowScriptsAudit,
  declarationsIncomplete: boolean,
  duplicate: boolean,
): ScannerGap | undefined {
  if (audit.shapeError) {
    const readable = [audit.pinned, audit.unpinned, audit.stale, audit.denied].some(
      ({ length }) => length > 0,
    );
    return { status: readable ? "partial" : "malformed", reason: audit.shapeError };
  }
  if (declarationsIncomplete)
    return { status: "partial", reason: "package.json dependency declarations are incomplete" };
  if (duplicate) return { status: "partial", reason: duplicateManifest };
}

function withoutReadableGrants(gap: ScannerGap): SecurityCheckResult {
  return scannerEvidence({ ...base, status: "warn", detail: "" }, 0, gap);
}

function mergeGrantGaps(
  manifest: ScannerGap | undefined,
  ledger: ScannerGap | undefined,
): ScannerGap | undefined {
  if (!manifest || !ledger) return manifest ?? ledger;
  return { status: "partial", reason: `${manifest.reason}. ${ledger.reason}` };
}

function grantResult(
  text: string,
  audit: AllowScriptsAudit,
  coverage: TriageCoverage,
  gap: ScannerGap | undefined,
): SecurityCheckResult {
  const problems = scriptGrantProblems(audit, coverage);
  if (!problems.length) {
    const denied = audit.denied.length > 0 ? ` · ${audit.denied.length} denied` : "";
    return scannerEvidence(
      {
        ...base,
        status: "pass",
        detail: `${audit.pinned.length} grant(s), every one pinned to an exact version${denied}`,
      },
      0,
      gap,
    );
  }
  const high = coverage.untriaged.length > 0;
  const count = problems.reduce((total, { keys }) => total + keys.length, 0);
  const result = scannerEvidence(
    {
      ...base,
      status: "warn",
      severity: high ? "high" : "medium",
      detail: problems.map(({ detail }) => detail).join(". "),
      hasFindings: true,
      expectedLocatedFindingCount: count,
      findingSources: manifestFindingSources(text, problems),
      suggestion: high
        ? "triage before granting: `kit triage npm <pkg>`, then re-approve pinned (`npm install-scripts approve <pkg>`); clear outlived grants with `npm install-scripts prune`"
        : "re-approve pinned (`npm install-scripts approve <pkg>` writes <pkg>@<version> by default), and clear the outlived ones with `npm install-scripts prune`",
    },
    count,
    gap,
  );
  return !gap && coverage.stale.length ? { ...result, evidenceStatus: "stale" } : result;
}

/** Review declarations in the root npm manifest. The triage ledger keeps its existing scope. */
export async function checkAllowScripts(root: string): Promise<SecurityCheckResult> {
  const input = readAllowScripts(root);
  if (input.status === "missing") {
    return { ...base, status: "skip", detail: "no package.json", evidenceStatus: "missing" };
  }
  if (input.status !== "read") return withoutReadableGrants(input);
  const field = input.doc.allowScripts;
  if (field === undefined) {
    return input.duplicate
      ? withoutReadableGrants({ status: "partial", reason: duplicateManifest })
      : {
          ...base,
          status: "skip",
          detail:
            "no install-script grant (only npm 12+ skips dependency install scripts by default)",
          evidenceStatus: "complete-empty",
        };
  }
  const declared = declaredPackages(input.doc);
  const audit = auditAllowScripts(field, declared.names, !declared.incomplete);
  const manifestGap = grantGap(audit, declared.incomplete, input.duplicate);
  if (manifestGap?.status === "malformed") return withoutReadableGrants(manifestGap);
  const grants = [...audit.pinned, ...audit.unpinned];
  const { coverage, gap } = observeGrantTriage(root, grants);
  return grantResult(input.text, audit, coverage, mergeGrantGaps(manifestGap, gap));
}
