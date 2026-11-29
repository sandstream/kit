import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import type { ScannerGap } from "./check-scanner-evidence.js";
import { packageName } from "./incoming-trust/npm-lock-read.js";
import { TRIAGE_LOG_FILE, type TriageLogEntry } from "./triage-receipt.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

const MAX_LEDGER_BYTES = 8 * 1024 * 1024;
const MAX_RECORD_BYTES = 64 * 1024;
const ISO_UTC = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,3}))?Z$/;

export type TriageLogRow = Pick<TriageLogEntry, "type" | "target" | "timestamp">;
type LedgerObservation = { rows: TriageLogRow[]; gap?: ScannerGap };

function receiptTime(timestamp: string): number {
  const match = ISO_UTC.exec(timestamp);
  if (!match) return NaN;
  const canonical = `${match[1]}.${(match[2] ?? "").padEnd(3, "0")}Z`;
  const date = new Date(canonical);
  const at = date.getTime();
  return Number.isFinite(at) && date.toISOString() === canonical ? at : NaN;
}

function receiptText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && !/\p{C}/u.test(value);
}

function npmTarget(target: string): boolean {
  const at = target.lastIndexOf("@");
  if (at <= 0) return packageName(target);
  return packageName(target.slice(0, at)) && target.slice(at + 1).trim().length > 0;
}

function readRow(record: Buffer, now: number): TriageLogRow | undefined {
  // parseJsonObject can accept a document BOM. A JSONL record must start without one.
  if (record[0] === 0xef && record[1] === 0xbb && record[2] === 0xbf) return undefined;
  const parsed = parseJsonObject(record, MAX_RECORD_BYTES);
  if (!("value" in parsed)) return undefined;
  const { type, target, timestamp } = parsed.value;
  if (!receiptText(type) || !receiptText(target) || !receiptText(timestamp)) return undefined;
  const at = receiptTime(timestamp);
  if (!Number.isFinite(at)) return undefined;
  if (type === "npm" && (!npmTarget(target) || !(at <= now))) return undefined;
  return { type, target, timestamp };
}

function readLedgerRows(bytes: Buffer, now: number): LedgerObservation {
  const rows: TriageLogRow[] = [];
  let incomplete = false;
  for (let start = 0; start < bytes.length;) {
    const newline = bytes.indexOf(0x0a, start);
    const end = newline === -1 ? bytes.length : newline;
    const record = bytes.subarray(start, end);
    start = end + 1;
    if (record.every((byte) => byte === 0x20 || byte === 0x09 || byte === 0x0d)) continue;
    const row = readRow(record, now);
    if (row) rows.push(row);
    else incomplete = true;
  }
  if (!incomplete) return { rows };
  return {
    rows,
    gap: {
      status: rows.length ? "partial" : "malformed",
      reason: "the install-script triage ledger contains invalid or oversized records",
    },
  };
}

function unavailable(): LedgerObservation {
  return {
    rows: [],
    gap: {
      status: "unavailable",
      reason: "the install-script triage ledger could not be read as a bounded regular file",
    },
  };
}

/** Read the local ledger. Valid rows remain visible when another record is malformed. */
export function readGrantTriageLedger(root: string, now: number): LedgerObservation {
  const path = resolve(root, TRIAGE_LOG_FILE);
  let bytes: Buffer | null;
  try {
    const observed = lstatSync(path, { bigint: true, throwIfNoEntry: false });
    if (!observed) {
      return {
        rows: [],
        gap: { status: "missing", reason: "the install-script triage ledger is absent" },
      };
    }
    if (!observed.isFile()) return unavailable();
    bytes = readRegularFileBytesIfPresent(path, MAX_LEDGER_BYTES, observed);
  } catch {
    return unavailable();
  }
  return bytes === null ? unavailable() : readLedgerRows(bytes, now);
}
