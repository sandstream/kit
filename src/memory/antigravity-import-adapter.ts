/**
 * Google Antigravity (`agy`) transcript import adapter (modules plan, phase 4c).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads the three Antigravity brain roots under
 * `~/.gemini/{antigravity-cli,antigravity-ide,antigravity}/brain/<id>/`,
 * preferring `transcript_full.jsonl` and falling back to `transcript.jsonl`.
 * Opaque `.pb` files are ignored. Explicitly reports `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const ANTIGRAVITY_SOURCE = "antigravity";

type Role = "user" | "assistant";

function getAntigravityRoots(overrideBase?: string): string[] {
  const base = overrideBase ?? process.env.KIT_ANTIGRAVITY_DIR ?? join(homedir(), ".gemini");
  return ["antigravity-cli", "antigravity-ide", "antigravity"].map((seg) => join(base, seg));
}

function roleOf(rec: Record<string, unknown>): Role | null {
  const tag = String(rec.source ?? rec.type ?? rec.role ?? "").toUpperCase();
  if (tag.includes("USER")) return "user";
  if (tag.includes("MODEL") || tag.includes("PLANNER") || tag.includes("ASSISTANT")) {
    return "assistant";
  }
  return null;
}

function extractNestedText(obj: Record<string, unknown>, depth: number): string {
  for (const field of ["content", "text", "message", "prompt", "parts"]) {
    const v = obj[field];
    if (typeof v === "string" && v.trim()) return v;
    if (v && typeof v === "object") {
      const nested = textOf(v, depth + 1);
      if (nested) return nested;
    }
  }
  return "";
}

function textOf(node: unknown, depth = 0): string {
  if (typeof node === "string") return node;
  if (depth > 4 || node === null || typeof node !== "object") return "";
  if (Array.isArray(node)) {
    return node
      .map((n) => textOf(n, depth + 1))
      .filter(Boolean)
      .join("\n");
  }
  return extractNestedText(node as Record<string, unknown>, depth);
}

function preferredTranscript(brainDir: string, conv: string): string | null {
  const logDir = join(brainDir, conv, ".system_generated", "logs");
  const full = join(logDir, "transcript_full.jsonl");
  if (existsSync(full)) return full;
  const truncated = join(logDir, "transcript.jsonl");
  return existsSync(truncated) ? truncated : null;
}

function listTranscriptsForRoot(root: string): { sessionId: string; filePath: string }[] {
  const brainDir = join(root, "brain");
  if (!existsSync(brainDir)) return [];
  const prefix = basename(root);
  const out: { sessionId: string; filePath: string }[] = [];
  for (const entry of readdirSync(brainDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const filePath = preferredTranscript(brainDir, entry.name);
    if (filePath) {
      out.push({ sessionId: `${prefix}:${entry.name}`, filePath });
    }
  }
  return out;
}

function stableUuid(sessionId: string, ordinal: number, role: Role, content: string): string {
  const digest = createHash("sha256")
    .update(`${role}\n${ordinal}\n${content}`)
    .digest("hex")
    .slice(0, 16);
  return `antigravity:${sessionId}:${digest}`;
}

function parseTranscriptLine(
  trimmed: string,
  batch: ImportedSessionBatch,
  ordinal: number,
): "ok" | "skip" | "corrupt" {
  let rec: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "corrupt";
    rec = parsed as Record<string, unknown>;
  } catch {
    return "corrupt";
  }
  const role = roleOf(rec);
  if (!role) return "skip";
  const content = textOf(rec).trim();
  if (!content) return "skip";
  const timestamp = typeof rec.timestamp === "string" ? rec.timestamp : undefined;
  batch.messages.push({
    uuid: stableUuid(batch.sessionId, ordinal, role, content),
    sessionId: batch.sessionId,
    type: role,
    role,
    content,
    timestamp,
  });
  if (timestamp && (!batch.firstMessageAt || timestamp < batch.firstMessageAt)) {
    batch.firstMessageAt = timestamp;
  }
  if (timestamp && (!batch.lastMessageAt || timestamp > batch.lastMessageAt)) {
    batch.lastMessageAt = timestamp;
  }
  return "ok";
}

function parseTranscriptFile(filePath: string, sessionId: string): ImportedSessionBatch {
  const batch: ImportedSessionBatch = {
    source: ANTIGRAVITY_SOURCE,
    sessionId,
    project: basename(dirname(dirname(dirname(filePath)))),
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let ordinal = 0;
  for (const line of readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const outcome = parseTranscriptLine(trimmed, batch, ordinal + 1);
    if (outcome === "ok") ordinal += 1;
    else if (outcome === "corrupt") batch.corruptLines += 1;
  }
  return batch;
}

function readRootTranscripts(
  root: string,
  sessions: ImportedSessionBatch[],
): { ok: true; corruptLines: number } | { ok: false; result: ImportAdapterResult } {
  let entries: { sessionId: string; filePath: string }[];
  try {
    entries = listTranscriptsForRoot(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      result: { status: "unreadable", source: ANTIGRAVITY_SOURCE, path: root, reason },
    };
  }
  let corruptLines = 0;
  for (const { sessionId, filePath } of entries) {
    try {
      const batch = parseTranscriptFile(filePath, sessionId);
      corruptLines += batch.corruptLines;
      sessions.push(batch);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        result: { status: "unreadable", source: ANTIGRAVITY_SOURCE, path: filePath, reason },
      };
    }
  }
  return { ok: true, corruptLines };
}

function readAntigravityTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const roots = getAntigravityRoots(opts.sourceDir);
  const existingRoots = roots.filter((r) => existsSync(r));
  const reportPath = opts.sourceDir ?? dirname(roots[0] ?? "");
  if (existingRoots.length === 0) {
    return { status: "missing", source: ANTIGRAVITY_SOURCE, path: reportPath };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptLines = 0;
  for (const root of existingRoots) {
    const outcome = readRootTranscripts(root, sessions);
    if (!outcome.ok) return outcome.result;
    corruptLines += outcome.corruptLines;
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: ANTIGRAVITY_SOURCE,
      path: reportPath,
      reason: `no valid messages parsed across ${corruptLines} malformed line(s)`,
      corruptLines,
    };
  }

  return {
    status: "ok",
    source: ANTIGRAVITY_SOURCE,
    path: reportPath,
    sessions,
    toolCaptureSupported: false,
    corruptLines,
  };
}

export const antigravityImportAdapter: ImportAdapter = {
  source: ANTIGRAVITY_SOURCE,
  supportsToolCapture: false,
  read: readAntigravityTranscripts,
};
