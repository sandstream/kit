/**
 * `kit check` security row `crypto inventory`: which cryptographic algorithms the project's own
 * source names, and which of them are broken today or breakable by a quantum computer.
 *
 * The ONCD/NSA/CISA statement of 2026-12-02 and EO 14412 start migration with an inventory
 * (kit-research `oncd-nsa-cisa-ai-crypto-statement-vs-kit`); Semgrep's registry packs found none
 * of the fixture's five weak uses. The scan reads literal algorithm names in JavaScript/TypeScript,
 * Python, Go, Java/Kotlin/Scala, Ruby, PHP and C# (`crypto-inventory.ts`), never key material.
 * Deterministic and bounded: no network, no model, capped file count, size and depth; dependency
 * and build directories (`node_modules`, `vendor`, `dist`, …), dot directories and tests are skipped.
 *
 * Broken uses and RSA/DSA/DH keys under kit's 3072-bit floor warn (fail with
 * `KIT_CRYPTO_BROKEN=fail`); quantum-vulnerable ones are listed with counts and never move
 * the verdict. `kit sbom --cbom` writes every use as a CycloneDX 1.6 cryptographic asset.
 */
import { closeSync, fstatSync, openSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { isCryptoSource, scanCryptoText, type CryptoUse } from "./crypto-inventory.js";

const NAME = "crypto inventory";

const SKIP_DIRS = new Set([
  "node_modules",
  "vendor",
  "dist",
  "build",
  "out",
  "target",
  "coverage",
  "bower_components",
  "third_party",
  "__pycache__",
  "venv",
  "site-packages",
  "testdata",
  "fixtures",
  "__fixtures__",
  "__tests__",
  "__mocks__",
]);
const TEST_FILE =
  /(?:\.(?:test|spec|test-support)\.[cm]?[jt]sx?|_test\.(?:go|py|rb)|(?:^|[\\/])test_[^\\/]*\.py|Tests?\.(?:java|kt|cs)|_spec\.rb|Test\.php)$/i;
const TEST_DIR = /(?:^|\/)(?:tests?|spec)\//i;

/** Scan bounds. Tests pass smaller ones. */
export interface CryptoInventoryLimits {
  maxFiles: number;
  maxFileBytes: number;
  maxDepth: number;
}
const LIMITS: CryptoInventoryLimits = { maxFiles: 10_000, maxFileBytes: 512 * 1024, maxDepth: 20 };

/** What the walk saw. Exported for `kit sbom --cbom` and the row tests. */
export interface CryptoInventory {
  uses: CryptoUse[];
  filesScanned: number;
  /** Paths the scan could not cover (limit reached, unreadable): the inventory is incomplete. */
  gaps: string[];
  /** Source files over the size bound, usually generated bundles: listed, not read. */
  oversized: string[];
}

function wanted(name: string, rel: string): boolean {
  return isCryptoSource(name) && !TEST_FILE.test(rel) && !TEST_DIR.test(rel);
}

function listSources(root: string, limits: CryptoInventoryLimits, gaps: string[]): string[] {
  const files: string[] = [];
  const visit = (dir: string, depth: number): void => {
    if (depth > limits.maxDepth)
      return void gaps.push(`depth limit reached at ${display(root, dir)}`);
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return void gaps.push(`cannot list ${display(root, dir)}`);
    }
    for (const entry of entries) {
      if (files.length > limits.maxFiles) return;
      if (entry.name.startsWith(".")) continue;
      const path = join(dir, entry.name);
      if (entry.isDirectory() && !SKIP_DIRS.has(entry.name)) visit(path, depth + 1);
      else if (entry.isFile() && wanted(entry.name, display(root, path))) files.push(path);
    }
  };
  visit(root, 0);
  if (files.length <= limits.maxFiles) return files.sort();
  gaps.push(`file limit reached (${limits.maxFiles})`);
  return files.sort().slice(0, limits.maxFiles);
}

/** A root-relative path with `/` separators, as findings print it on every platform. */
function display(root: string, path: string): string {
  return relative(root, path).split(sep).join("/") || ".";
}

/** One descriptor for the size check and the read, so the file cannot change between them. */
function readSource(path: string, max: number): string | "oversized" {
  const fd = openSync(path, "r");
  try {
    if (fstatSync(fd).size > max) return "oversized";
    return readFileSync(fd, "utf8");
  } finally {
    closeSync(fd);
  }
}

/** Walk `root` and scan every source file within the bounds. */
export function inventoryCrypto(
  root: string,
  limits: CryptoInventoryLimits = LIMITS,
): CryptoInventory {
  const inv: CryptoInventory = { uses: [], filesScanned: 0, gaps: [], oversized: [] };
  for (const path of listSources(root, limits, inv.gaps)) {
    const rel = display(root, path);
    let text: string;
    try {
      const got = readSource(path, limits.maxFileBytes);
      if (got === "oversized") {
        inv.oversized.push(rel);
        continue;
      }
      text = got;
    } catch {
      inv.gaps.push(`cannot read ${rel}`);
      continue;
    }
    inv.filesScanned++;
    inv.uses.push(...scanCryptoText(text, rel));
  }
  return inv;
}

const short = (items: string[], max = 5): string =>
  items.slice(0, max).join(", ") + (items.length > max ? `, +${items.length - max} more` : "");

/** `RSA x2, ECDH prime256v1 x1`, most frequent first. */
function counts(uses: CryptoUse[]): string {
  const by = new Map<string, number>();
  for (const u of uses) by.set(u.algorithm, (by.get(u.algorithm) ?? 0) + 1);
  const sorted = [...by].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
  return short(sorted.map(([alg, n]) => `${alg} x${n}`));
}

const where = (u: CryptoUse): string => `${u.file}:${u.line}`;

function summary(inv: CryptoInventory): string {
  const quantum = inv.uses.filter((u) => u.status === "quantum-vulnerable");
  const ok = inv.uses.filter((u) => u.status === "ok");
  const parts: string[] = [];
  if (quantum.length)
    parts.push(
      `${quantum.length} quantum-vulnerable (informational): ${counts(quantum)}; at ${short(quantum.map(where), 3)}`,
    );
  if (ok.length) parts.push(`${ok.length} other: ${counts(ok)}`);
  if (inv.oversized.length)
    parts.push(
      `${inv.oversized.length} file(s) over the size bound not read: ${short(inv.oversized, 3)}`,
    );
  return parts.join("; ");
}

const FIX =
  "Replace MD5/SHA-1 signatures with SHA-256 or better, DES/3DES/RC4 with AES-GCM or ChaCha20-Poly1305, and RSA/DSA/DH keys under 3072 bits (kit's floor, the owner's decision after NSA's RSA-3072 stopgap) with larger ones. `kit sbom --cbom` lists every use.";

const listed = (uses: CryptoUse[]): string =>
  short(uses.map((u) => `${where(u)} ${u.algorithm} (${u.reason})`));

/** Broken and under-floor uses warn alike; `KIT_CRYPTO_BROKEN=fail` fails on either. */
function findingRow(inv: CryptoInventory, flagged: CryptoUse[]): SecurityCheckResult {
  const fail = process.env.KIT_CRYPTO_BROKEN === "fail";
  const broken = flagged.filter((u) => u.status === "broken");
  const floor = flagged.filter((u) => u.status === "under-floor");
  const parts = [
    ...(broken.length ? [`${broken.length} broken: ${listed(broken)}`] : []),
    ...(floor.length ? [`${floor.length} under kit's 3072-bit floor: ${listed(floor)}`] : []),
    summary(inv),
    ...(inv.gaps.length ? [`incomplete: ${short(inv.gaps, 3)}`] : []),
  ];
  return {
    category: "exposure",
    name: NAME,
    status: fail ? "fail" : "warn",
    severity: "medium",
    detail: parts.filter(Boolean).join("; "),
    files: [...new Set(flagged.map((u) => u.file))],
    suggestion: FIX,
  };
}

/** Judge an inventory into the single `crypto inventory` row. */
export function judgeCryptoInventory(inv: CryptoInventory): SecurityCheckResult {
  const base = { category: "exposure" as const, name: NAME };
  const flagged = inv.uses.filter((u) => u.status === "broken" || u.status === "under-floor");
  if (flagged.length) return findingRow(inv, flagged);
  const rest = summary(inv);
  if (inv.gaps.length) {
    const detail = `incomplete scan: ${short(inv.gaps, 3)}${rest ? `; ${rest}` : ""}`;
    return { ...base, status: "warn", didNotRun: true, detail };
  }
  if (!inv.uses.length) {
    const tail = rest ? `; ${rest}` : "";
    return {
      ...base,
      status: "skip",
      detail: `no algorithm named in ${inv.filesScanned} source file(s)${tail}`,
    };
  }
  return {
    ...base,
    status: "pass",
    detail: `${inv.uses.length} use(s) in ${new Set(inv.uses.map((u) => u.file)).size} file(s), none broken; ${rest}`,
  };
}

export async function checkCryptoInventory(root: string): Promise<SecurityCheckResult> {
  return judgeCryptoInventory(inventoryCrypto(root));
}
