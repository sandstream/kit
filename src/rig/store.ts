/**
 * Where the rig keeps what it was given and what it decided, under `.kit/rig/<input-id>/`:
 *
 *   findings/<sha256>.jsonl   each ingested file, byte-for-byte, named by its own hash
 *   results/<ts>-<digest>.json every adjudication, write-once, named by its time and the
 *                             SHA-256 of its receipt payload (first 16 hex digits)
 *   result.json               a copy of the latest adjudication, for the readers that want one
 *
 * Keying by the input id means findings for one frozen question are never mixed with findings
 * for another: change the prompt, a patch or the manifest and the id changes with it. Storing
 * files by their hash makes a re-ingest of the same file a no-op and lets a receipt name
 * exactly which files produced its numbers.
 */
import { createHash } from "node:crypto";
import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { RunOutcome } from "./adjudicate.js";
import type { ConfigStats } from "./report.js";
import type { RunMark } from "./findings.js";
import type { Instrument } from "./instruments.js";

const RIG_DIR = join(".kit", "rig");

export interface RigReceipt {
  inputId: string;
  findings: string[];
  summary: Record<
    string,
    { tuneRecall: number | null; holdoutRecall: number | null; controlFpRate: number | null }
  >;
  /** base64 Ed25519 signature over `receiptPayload(...)`, or null when no identity could sign. */
  signature: string | null;
  unsignedReason?: string;
}

export interface RigResult {
  inputId: string;
  adjudicatedAt: string;
  outcomes: RunOutcome[];
  unknownTargets: RunMark[];
  stats: ConfigStats[];
  warnings: string[];
  /**
   * The model, version and declared `model_digest` behind the runs, per config. Bound by the
   * receipt through the findings file hashes it signs. Absent in a result.json written before it.
   */
  instruments?: Instrument[];
  receipt: RigReceipt;
}

export function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function inputDir(cwd: string, inputId: string): string {
  return join(cwd, RIG_DIR, inputId);
}

/** Store an ingested findings file under its hash. Returns the hash and whether it was new. */
export async function saveFindings(
  cwd: string,
  inputId: string,
  text: string,
): Promise<{ sha: string; added: boolean }> {
  const sha = sha256(text);
  const dir = join(inputDir(cwd, inputId), "findings");
  await mkdir(dir, { recursive: true });
  const existing = await readdir(dir).catch(() => [] as string[]);
  if (existing.includes(`${sha}.jsonl`)) return { sha, added: false };
  await writeFile(join(dir, `${sha}.jsonl`), text, { flag: "wx" });
  return { sha, added: true };
}

/** Every stored findings file for an input, in hash order. */
export async function loadFindings(
  cwd: string,
  inputId: string,
): Promise<{ sha: string; text: string }[]> {
  const dir = join(inputDir(cwd, inputId), "findings");
  const names = (await readdir(dir).catch(() => [] as string[]))
    .filter((n) => /^[0-9a-f]{64}\.jsonl$/.test(n))
    .sort();
  const out: { sha: string; text: string }[] = [];
  for (const name of names) {
    out.push({ sha: name.slice(0, 64), text: await readFile(join(dir, name), "utf8") });
  }
  return out;
}

/** The other input ids on record, so a report can say what it did not mix in. */
export async function otherInputs(cwd: string, inputId: string): Promise<string[]> {
  const names = await readdir(join(cwd, RIG_DIR)).catch(() => [] as string[]);
  return names.filter((n) => /^[0-9a-f]{64}$/.test(n) && n !== inputId).sort();
}

/** The write-once file name of one adjudication: its time (Windows-safe) and receipt digest. */
function recordName(result: RigResult, attempt: number): string {
  const ts = result.adjudicatedAt.replace(/[:.]/g, "-");
  const { inputId, findings, summary } = result.receipt;
  const digest = sha256(receiptPayload(inputId, findings, summary)).slice(0, 16);
  return `${ts}-${digest}${attempt === 0 ? "" : `-${attempt}`}.json`;
}

/**
 * Keep an adjudication: a new write-once record under `results/`, then `result.json` as the
 * latest copy. A re-adjudication adds a record and never replaces an earlier one. Two records
 * with the same time and digest get a numbered suffix rather than overwrite each other.
 */
export async function writeResult(
  cwd: string,
  result: RigResult,
): Promise<{ path: string; record: string }> {
  const dir = join(inputDir(cwd, result.inputId), "results");
  await mkdir(dir, { recursive: true });
  const body = `${JSON.stringify(result, null, 2)}\n`;
  let record = "";
  for (let attempt = 0; !record; attempt++) {
    const candidate = join(dir, recordName(result, attempt));
    try {
      await writeFile(candidate, body, { flag: "wx" });
      record = candidate;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST" || attempt >= 99) throw err;
    }
  }
  const path = join(inputDir(cwd, result.inputId), "result.json");
  await writeFile(path, body);
  return { path, record };
}

export async function readResult(cwd: string, inputId: string): Promise<RigResult | null> {
  try {
    return JSON.parse(
      await readFile(join(inputDir(cwd, inputId), "result.json"), "utf8"),
    ) as RigResult;
  } catch {
    return null;
  }
}

/** One kept adjudication; `result` is null when the file could not be read or parsed. */
export interface ResultRecord {
  file: string;
  result: RigResult | null;
}

/** Every kept adjudication for an input, oldest first (the names start with the ISO time). */
export async function listResults(cwd: string, inputId: string): Promise<ResultRecord[]> {
  const dir = join(inputDir(cwd, inputId), "results");
  const names = (await readdir(dir).catch(() => [] as string[]))
    .filter((n) => n.endsWith(".json"))
    .sort();
  const out: ResultRecord[] = [];
  for (const file of names) {
    try {
      out.push({ file, result: JSON.parse(await readFile(join(dir, file), "utf8")) as RigResult });
    } catch {
      out.push({ file, result: null });
    }
  }
  return out;
}

/** One recall summary per config, rounded to 4 places so the signed bytes are stable. */
export function summarise(stats: ConfigStats[]): RigReceipt["summary"] {
  const r = (v: number | undefined | null): number | null =>
    v === undefined || v === null ? null : Math.round(v * 10000) / 10000;
  return Object.fromEntries(
    stats.map((s) => [
      s.config,
      {
        tuneRecall: r(s.tune.recall?.mean),
        holdoutRecall: r(s.holdout.recall?.mean),
        controlFpRate: r(s.controls.falsePositiveRate?.mean),
      },
    ]),
  );
}

/** The exact bytes a receipt signs: input id, findings hashes and summary, keys sorted. */
export function receiptPayload(
  inputId: string,
  findings: string[],
  summary: RigReceipt["summary"],
): string {
  const configs = Object.keys(summary).sort();
  return JSON.stringify({
    kind: "kit-rig-receipt-v1",
    inputId,
    findings: [...findings].sort(),
    summary: configs.map((c) => [
      c,
      summary[c].tuneRecall,
      summary[c].holdoutRecall,
      summary[c].controlFpRate,
    ]),
  });
}
