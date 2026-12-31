/**
 * Factory Droid transcript import adapter (modules plan, phase 4j).
 *
 * Implements the memory-owned `ImportAdapter` contract without exposing raw
 * SQLite writes. Reads `~/.factory/projects/<projectHash>/<session>.jsonl`,
 * reuses `extractText` from `src/memory/content.ts`, and explicitly reports
 * `supportsToolCapture: false`.
 */
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { extractText, type Content } from "./content.js";
import type {
  ImportAdapter,
  ImportAdapterResult,
  ImportedSessionBatch,
  ImportReadOptions,
} from "./import-contract.js";

const DROID_SOURCE = "droid";

interface DroidRecord {
  type?: string;
  uuid?: string;
  sessionId?: string;
  timestamp?: string;
  cwd?: string;
  role?: string;
  content?: unknown;
  message?: {
    role?: string;
    content?: unknown;
  };
}

function getDroidProjectsDir(override?: string): string {
  if (override) return override;
  const base = process.env.KIT_DROID_DIR ?? join(homedir(), ".factory");
  return join(base, "projects");
}

function roleOf(rec: DroidRecord): "user" | "assistant" | null {
  const isRole = (r: unknown): r is "user" | "assistant" => r === "user" || r === "assistant";
  // `type` can name the kind of record ("message") instead of who wrote it.
  return [rec.message?.role, rec.role, rec.type].find(isRole) ?? null;
}

function contentOf(rec: DroidRecord): string {
  const c = rec.message?.content ?? rec.content;
  if (typeof c === "string") return c;
  return extractText(c as Content);
}

function collectJsonlFiles(dir: string, out: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) collectJsonlFiles(full, out);
    else if (entry.isFile() && entry.name.endsWith(".jsonl")) out.push(full);
  }
  return out;
}

function stableUuid(sessionId: string, idx: number, role: string, text: string): string {
  const digest = createHash("sha256").update(`${role}\n${idx}\n${text}`).digest("hex").slice(0, 16);
  return `droid:${sessionId}:${digest}`;
}

function appendDroidLine(
  trimmed: string,
  batch: ImportedSessionBatch,
  idx: number,
): "ok" | "skip" | "corrupt" {
  let rec: DroidRecord;
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return "corrupt";
    rec = parsed as DroidRecord;
  } catch {
    return "corrupt";
  }
  const role = roleOf(rec);
  if (!role) return "skip";
  const text = contentOf(rec).trim();
  if (!text) return "skip";
  const uuid = rec.uuid ?? stableUuid(batch.sessionId, idx, role, text);
  batch.messages.push({
    uuid,
    sessionId: batch.sessionId,
    type: role,
    role,
    content: text,
    timestamp: rec.timestamp,
    cwd: rec.cwd,
  });
  return "ok";
}

function parseDroidFile(filePath: string): ImportedSessionBatch {
  const batch: ImportedSessionBatch = {
    source: DROID_SOURCE,
    sessionId: `droid:${basename(filePath, ".jsonl")}`,
    project: basename(dirname(filePath)),
    messages: [],
    tools: [],
    corruptLines: 0,
  };
  let idx = 0;
  for (const rawLine of readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    const outcome = appendDroidLine(trimmed, batch, idx + 1);
    if (outcome === "ok") idx += 1;
    else if (outcome === "corrupt") batch.corruptLines += 1;
  }
  return batch;
}

function readDroidTranscripts(opts: ImportReadOptions = {}): ImportAdapterResult {
  const root = getDroidProjectsDir(opts.sourceDir);
  if (!existsSync(root)) {
    return { status: "missing", source: DROID_SOURCE, path: root };
  }
  let files: string[];
  try {
    files = collectJsonlFiles(root);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    return { status: "unreadable", source: DROID_SOURCE, path: root, reason };
  }

  const sessions: ImportedSessionBatch[] = [];
  let corruptLines = 0;
  for (const filePath of files) {
    try {
      const batch = parseDroidFile(filePath);
      corruptLines += batch.corruptLines;
      sessions.push(batch);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return { status: "unreadable", source: DROID_SOURCE, path: filePath, reason };
    }
  }

  const totalMessages = sessions.reduce((sum, s) => sum + s.messages.length, 0);
  if (totalMessages === 0 && corruptLines > 0) {
    return {
      status: "corrupt",
      source: DROID_SOURCE,
      path: root,
      reason: `no valid messages parsed across ${corruptLines} malformed line(s)`,
      corruptLines,
    };
  }
  return {
    status: "ok",
    source: DROID_SOURCE,
    path: root,
    sessions,
    toolCaptureSupported: false,
    corruptLines,
  };
}

export const droidImportAdapter: ImportAdapter = {
  source: DROID_SOURCE,
  supportsToolCapture: false,
  read: readDroidTranscripts,
};
