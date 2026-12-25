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
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
} from "node:fs";
import { join, relative, sep } from "node:path";
import type { SecurityCheckResult } from "./security-types.js";
import { isCryptoSource, scanCryptoText, type CryptoUse } from "./crypto-inventory.js";
import {
  HEADER_BYTES,
  isBinaryMaterial,
  scanCryptoMaterial,
  type CryptoMaterial,
  type MaterialRisk,
} from "./crypto-material.js";
import { isNginxConf, scanTlsSettings, type TlsSetting } from "./tls-settings.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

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
  /** TLS versions set in code and nginx files (`tls-settings.ts`). */
  tls: TlsSetting[];
  filesScanned: number;
  /** Paths the scan could not cover (limit reached, unreadable): the inventory is incomplete. */
  gaps: string[];
  /** Source files over the size bound, usually generated bundles: listed, not read. */
  oversized: string[];
}

function wanted(name: string, rel: string): boolean {
  return (isCryptoSource(name) || isNginxConf(name)) && !TEST_FILE.test(rel) && !TEST_DIR.test(rel);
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
  const inv: CryptoInventory = { uses: [], tls: [], filesScanned: 0, gaps: [], oversized: [] };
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
    if (isCryptoSource(rel)) inv.uses.push(...scanCryptoText(text, rel));
    inv.tls.push(...scanTlsSettings(text, rel));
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

/** `SSL 3.0` sorts before `TLS 1.0`, and the versions in order: the names compare as text. */
const lowestTls = (tls: TlsSetting[]): string => tls.map((t) => t.lowest).sort()[0]!;

function summary(inv: CryptoInventory): string {
  const quantum = inv.uses.filter((u) => u.status === "quantum-vulnerable");
  const ok = inv.uses.filter((u) => u.status === "ok");
  const parts: string[] = [];
  if (quantum.length)
    parts.push(
      `${quantum.length} quantum-vulnerable (informational): ${counts(quantum)}; at ${short(quantum.map(where), 3)}`,
    );
  if (ok.length) parts.push(`${ok.length} other: ${counts(ok)}`);
  if (inv.tls.length) parts.push(`${inv.tls.length} TLS setting(s), lowest ${lowestTls(inv.tls)}`);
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

const TLS_FIX = "Set the lowest version to TLS 1.2 or 1.3: RFC 8996 deprecates 1.0 and 1.1.";

/** Broken and under-floor uses warn alike; `KIT_CRYPTO_BROKEN=fail` fails on either, not on TLS. */
function findingRow(inv: CryptoInventory, flagged: CryptoUse[]): SecurityCheckResult {
  const fail = flagged.length > 0 && process.env.KIT_CRYPTO_BROKEN === "fail";
  const tls = inv.tls.filter((t) => t.old);
  const tlsAt = short(tls.map((t) => `${t.file}:${t.line} ${t.lowest}`));
  const broken = flagged.filter((u) => u.status === "broken");
  const floor = flagged.filter((u) => u.status === "under-floor");
  const parts = [
    ...(broken.length ? [`${broken.length} broken: ${listed(broken)}`] : []),
    ...(floor.length ? [`${floor.length} under kit's 3072-bit floor: ${listed(floor)}`] : []),
    ...(tls.length ? [`${tls.length} setting(s) allow TLS under 1.2: ${tlsAt}`] : []),
    summary(inv),
    ...(inv.gaps.length ? [`incomplete: ${short(inv.gaps, 3)}`] : []),
  ];
  return {
    category: "exposure",
    name: NAME,
    status: fail ? "fail" : "warn",
    severity: "medium",
    detail: parts.filter(Boolean).join("; "),
    files: [...new Set([...flagged, ...tls].map((u) => u.file))],
    suggestion: [...(flagged.length ? [FIX] : []), ...(tls.length ? [TLS_FIX] : [])].join(" "),
  };
}

/** Judge an inventory into the single `crypto inventory` row. */
export function judgeCryptoInventory(inv: CryptoInventory): SecurityCheckResult {
  const base = { category: "exposure" as const, name: NAME };
  const flagged = inv.uses.filter((u) => u.status === "broken" || u.status === "under-floor");
  if (flagged.length || inv.tls.some((t) => t.old)) return findingRow(inv, flagged);
  const rest = summary(inv);
  if (inv.gaps.length) {
    const detail = `incomplete scan: ${short(inv.gaps, 3)}${rest ? `; ${rest}` : ""}`;
    return { ...base, status: "warn", didNotRun: true, detail };
  }
  if (!inv.uses.length && !inv.tls.length) {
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

// ---------------------------------------------------------------- committed keys and ciphertext

const MATERIAL_NAME = "committed keys and ciphertext";

/** Bounds for the tracked-file walk. Tests pass smaller ones. */
export interface MaterialLimits {
  maxFiles: number;
  maxFileBytes: number;
}
const MATERIAL_LIMITS: MaterialLimits = { maxFiles: 20_000, maxFileBytes: 512 * 1024 };

/** What the tracked-file walk saw. */
export interface MaterialInventory {
  materials: CryptoMaterial[];
  filesScanned: number;
  gaps: string[];
  /** Set when `root` is not a git work tree: there is nothing tracked to read. */
  notGit?: true;
}

// Opened without following a symlink (a symlink can point out of the repository) and without
// blocking on a FIFO, then checked through the descriptor, so nothing can change between the
// check and the read (CodeQL js/file-system-race). Windows has neither flag; there an lstat after
// the open refuses a symlink, and the read still goes through the descriptor.
const NO_FOLLOW = constants.O_NOFOLLOW;
const OPEN_FLAGS = constants.O_RDONLY | (NO_FOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);

/** Up to `max` bytes from the start of the open file `fd` of `size` bytes. */
function readFd(fd: number, size: number, max: number): Buffer {
  const buf = Buffer.alloc(Math.min(max, size));
  return buf.subarray(0, readSync(fd, buf, 0, buf.length, 0));
}

/** The bytes the scanner reads from one tracked file, or why it reads none; null for a symlink or
 * anything that is not a regular file. Throws when the file cannot be opened. */
function materialBytes(path: string, max: number): Buffer | "binary" | "oversized" | null {
  let fd: number;
  try {
    fd = openSync(path, OPEN_FLAGS);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ELOOP") return null; // a symlink
    throw err;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) return null;
    if (NO_FOLLOW === undefined && lstatSync(path).isSymbolicLink()) return null;
    const head = readFd(fd, st.size, HEADER_BYTES);
    if (isBinaryMaterial(head)) return head; // age and kit memory headers precede a binary body
    if (head.subarray(0, 8192).includes(0)) return "binary";
    if (st.size > max) return "oversized";
    return readFd(fd, st.size, max);
  } finally {
    closeSync(fd);
  }
}

/** Scan every tracked file within the bounds: tracked only, binaries and oversized files skipped. */
export async function inventoryCryptoMaterial(
  root: string,
  limits: MaterialLimits = MATERIAL_LIMITS,
): Promise<MaterialInventory> {
  const inv: MaterialInventory = { materials: [], filesScanned: 0, gaps: [] };
  const listing = await execFileNoThrow("git", ["ls-files", "--cached", "-z"], { cwd: root });
  if (!listing.ok) return { ...inv, notGit: true };
  const tracked = listing.stdout.split("\0").filter(Boolean);
  if (tracked.length > limits.maxFiles) inv.gaps.push(`file limit reached (${limits.maxFiles})`);
  let oversized = 0;
  for (const rel of tracked.slice(0, limits.maxFiles)) {
    let bytes: ReturnType<typeof materialBytes>;
    try {
      bytes = materialBytes(join(root, ...rel.split("/")), limits.maxFileBytes);
    } catch {
      continue; // deleted in the work tree, or a submodule entry: nothing to read
    }
    if (bytes === "oversized") oversized++;
    if (!Buffer.isBuffer(bytes)) continue;
    inv.filesScanned++;
    inv.materials.push(...scanCryptoMaterial(bytes, rel));
  }
  if (oversized) inv.gaps.push(`${oversized} file(s) over ${limits.maxFileBytes} bytes not read`);
  return inv;
}

const at = (m: CryptoMaterial): string =>
  `${m.file}:${m.line} ${m.format} ${m.algorithm}${m.count && m.format === "dotenvx" ? ` (${m.count} value(s))` : ""}${m.note ? ` (${m.note})` : ""}`;

/** Judge committed material into one row: warn on any quantum-vulnerable key or ciphertext, never fail. */
function judgeCryptoMaterial(inv: MaterialInventory): SecurityCheckResult {
  const base = { category: "exposure" as const, name: MATERIAL_NAME };
  if (inv.notGit)
    return { ...base, status: "skip", detail: "not a git work tree: nothing tracked" };
  const of = (risk: MaterialRisk, what?: "ciphertext") =>
    inv.materials.filter(
      (m) => m.risk === risk && (what ? m.what === what : m.what !== "ciphertext"),
    );
  const harvest = of("confidentiality", "ciphertext");
  const recipients = of("confidentiality");
  const signing = of("authenticity");
  const unknown = inv.materials.filter((m) => m.risk === "unknown");
  const safe = inv.materials.filter((m) => m.risk === "none");
  const priv = inv.materials.filter((m) => m.risk === "private");
  const parts = [
    ...(harvest.length
      ? [
          `${harvest.length} ciphertext(s) quantum-vulnerable for confidentiality (harvest now, decrypt later; git history keeps them after a key rotation): ${short(harvest.map(at))}`,
        ]
      : []),
    ...(recipients.length
      ? [
          `${recipients.length} public key(s) ciphertext is made for, quantum-vulnerable for confidentiality: ${short(recipients.map(at))}`,
        ]
      : []),
    ...(signing.length
      ? [
          `${signing.length} signing key(s) quantum-vulnerable for authenticity: ${short(signing.map(at))}`,
        ]
      : []),
    ...(unknown.length ? [`${unknown.length} not recognised: ${short(unknown.map(at))}`] : []),
    ...(safe.length
      ? [`${safe.length} passphrase-only or post-quantum: ${short(safe.map(at), 3)}`]
      : []),
    ...(priv.length
      ? [
          `${priv.length} private key(s) not read, judged by the \`secrets scan\` row: ${short(
            priv.map((m) => `${m.file}:${m.line}`),
            3,
          )}`,
        ]
      : []),
    ...(inv.gaps.length ? [`incomplete: ${short(inv.gaps, 3)}`] : []),
  ];
  // A block kit cannot read (often a test's placeholder) is listed and does not move the verdict.
  const flagged = [...harvest, ...recipients, ...signing];
  const detail = parts.join("; ");
  if (!flagged.length) {
    const none = `no quantum-vulnerable key or ciphertext in ${inv.filesScanned} tracked file(s)`;
    const status = safe.length ? "pass" : "skip";
    return { ...base, status, detail: detail ? `${none}; ${detail}` : none };
  }
  return {
    ...base,
    status: "warn",
    severity: "low",
    detail,
    files: [...new Set(flagged.map((m) => m.file))],
    suggestion:
      "A posture signal, not a vulnerability: plan to move long-lived ciphertext to a post-quantum or hybrid recipient (or a passphrase) when the tool allows, and rotate it out of git history if it must stay confidential for years. Signing keys move when the signer supports ML-DSA.",
  };
}

export async function checkCryptoMaterial(root: string): Promise<SecurityCheckResult> {
  return judgeCryptoMaterial(await inventoryCryptoMaterial(root));
}
