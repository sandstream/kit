/**
 * `kit check` row `tracked binaries`: executables, compiled code and archives committed to git.
 *
 * A reviewer cannot read a binary in a diff, which is where the xz backdoor hid its payload
 * (tracked-binaries.ts). The row lists each tracked binary that `.kit.toml` does not accept. An
 * accepted binary is named with its git blob id, so a changed file is listed again:
 *
 *   [[scan.binary_allow]]
 *   path = "tools/protoc"
 *   blob = "<git rev-parse HEAD:tools/protoc>"
 *   reason = "pinned protoc 29.3, checksum in tools/README.md"
 *
 * When ClamAV is installed, the binaries not accepted are scanned through kit's ClamAV delegate
 * (malware-scan.ts), at most 10 per run. A ClamAV hit fails the row. A scan that did not run is
 * named in the row and never counts as clean.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { parse as parseToml } from "smol-toml";
import type { SecurityCheckResult } from "./security-types.js";
import { scanFileForMalware, type MalwareScanResult } from "./malware-scan.js";
import {
  EXECUTABLE_KINDS,
  listTrackedBinaries,
  type BinaryInventory,
  type TrackedBinary,
} from "./tracked-binaries.js";

const NAME = "tracked binaries";
const SHOWN = 5;
export const SCAN_LIMIT = 10;

export interface BinaryAllow {
  blob: string;
  reason: string;
}

/** `[[scan.binary_allow]]` entries with a path, a blob and a reason; anything else is ignored. */
export function readBinaryAllow(root: string): Map<string, BinaryAllow> {
  const allow = new Map<string, BinaryAllow>();
  let doc: Record<string, unknown>;
  try {
    doc = parseToml(readFileSync(join(root, ".kit.toml"), "utf8")) as Record<string, unknown>;
  } catch {
    return allow;
  }
  const entries = (doc.scan as { binary_allow?: unknown } | undefined)?.binary_allow;
  if (!Array.isArray(entries)) return allow;
  for (const e of entries as Array<Record<string, unknown>>) {
    const { path, blob, reason } = e ?? {};
    if (typeof path === "string" && typeof blob === "string" && typeof reason === "string")
      if (reason.trim()) allow.set(path, { blob, reason });
  }
  return allow;
}

export type Scan = (absPath: string) => Promise<MalwareScanResult>;

export interface TrackedBinaryOptions {
  inventory?: BinaryInventory;
  scan?: Scan;
}

const human = (n: number): string =>
  n >= 1_048_576 ? `${(n / 1_048_576).toFixed(1)} MB` : `${Math.ceil(n / 1024)} KB`;
const label = (b: TrackedBinary, changed: boolean): string =>
  `${b.path} (${b.kind}, ${human(b.size)}${changed ? ", changed since accepted" : ""})`;

/** What ClamAV said about the binaries it was given, in one sentence each for hits and gaps. */
async function scanAll(root: string, list: TrackedBinary[], scan: Scan) {
  const hits: string[] = [];
  const gaps: string[] = [];
  for (const b of list.slice(0, SCAN_LIMIT)) {
    const r = await scan(join(root, ...b.path.split("/")));
    if (r.verdict === "malicious") hits.push(`${b.path}: ${r.signatures.join(", ")}`);
    else if (r.verdict !== "clean")
      gaps.push(r.verdict === "not-installed" ? "not-installed" : b.path);
  }
  if (list.length > SCAN_LIMIT) gaps.push(`${list.length - SCAN_LIMIT} over the scan limit`);
  return { hits, gaps };
}

function gapText(gaps: string[]): string {
  if (gaps.includes("not-installed"))
    return "not malware-scanned: ClamAV is not installed (kit security scan-artifact explains how)";
  return gaps.length ? `not malware-scanned: ${gaps.join(", ")}` : "ClamAV found nothing";
}

function acceptSnippet(b: TrackedBinary): string {
  return `[[scan.binary_allow]] path = "${b.path}", blob = "${b.blob}", reason = "<where it comes from and how it is verified>"`;
}

export async function checkTrackedBinaries(
  root: string,
  opts: TrackedBinaryOptions = {},
): Promise<SecurityCheckResult[]> {
  const base = { category: "supply-chain" as const, name: NAME };
  const inv = opts.inventory ?? listTrackedBinaries(root);
  if (inv.notGit) return [{ ...base, status: "skip", detail: "not a git work tree" }];
  const incomplete = inv.gaps.length ? `; incomplete: ${inv.gaps.join(", ")}` : "";
  const allow = readBinaryAllow(root);
  const open = inv.binaries.filter((b) => allow.get(b.path)?.blob !== b.blob);
  const accepted = inv.binaries.length - open.length;
  if (open.length === 0) {
    const what = accepted
      ? `${accepted} tracked binary file(s), each accepted in .kit.toml with its blob id`
      : `no executable, compiled or archive file among ${inv.filesRead} tracked file(s)`;
    if (inv.gaps.length)
      return [{ ...base, status: "warn", severity: "low", detail: `${what}${incomplete}` }];
    return [{ ...base, status: "pass", detail: what }];
  }
  const { hits, gaps } = await scanAll(root, open, opts.scan ?? ((p) => scanFileForMalware(p)));
  const shown = open
    .slice(0, SHOWN)
    .map((b) => label(b, allow.has(b.path)))
    .join(", ");
  const more = open.length > SHOWN ? `, +${open.length - SHOWN} more` : "";
  const scanned = hits.length ? `ClamAV found malware: ${hits.join("; ")}` : gapText(gaps);
  const detail = `${open.length} tracked binary file(s) not accepted in .kit.toml${accepted ? ` (${accepted} accepted)` : ""}: ${shown}${more}; ${scanned}${incomplete}`;
  const executable = open.some((b) => EXECUTABLE_KINDS.has(b.kind));
  return [
    {
      ...base,
      status: hits.length ? "fail" : "warn",
      severity: hits.length ? "high" : executable ? "medium" : "low",
      detail,
      files: open.map((b) => b.path),
      suggestion: hits.length
        ? "Do not run or open these files. Remove them from the repository, check where they came from, and check the machines that ran them."
        : `A reviewer cannot read a binary in a diff. Build it in CI from source, or fetch it with a pinned checksum. If it must stay, accept it with its blob id in .kit.toml, for example: ${acceptSnippet(open[0])}`,
    },
  ];
}
