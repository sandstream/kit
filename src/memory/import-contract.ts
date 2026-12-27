/**
 * Normalized transcript import contract owned by memory (modules plan, phase 3a).
 *
 * Adapters read their harness format and return normalized session batches.
 * They never hold a raw database handle and cannot bypass memory's write gate,
 * quarantine, tombstone, or redaction rules.
 *
 * Every outcome is explicit so an empty source is never confused with a missing,
 * unsupported, unreadable, or corrupt source.
 */

export interface ImportedToolRecord {
  messageUuid: string;
  sessionId: string;
  toolName: string;
  toolInput: string;
  timestamp?: string;
}

export interface ImportedMessageRecord {
  uuid: string;
  sessionId: string;
  parentUuid?: string;
  type: string;
  role?: string;
  content?: string;
  model?: string;
  timestamp?: string;
  cwd?: string;
  gitBranch?: string;
  version?: string;
  isSidechain?: boolean;
}

export interface ImportedSessionBatch {
  source: string;
  sessionId: string;
  project?: string;
  firstMessageAt?: string;
  lastMessageAt?: string;
  messages: ImportedMessageRecord[];
  tools: ImportedToolRecord[];
  /** Number of malformed lines skipped while reading this session. */
  corruptLines: number;
}

export type ImportAdapterResult =
  | {
      status: "ok";
      source: string;
      path: string;
      sessions: ImportedSessionBatch[];
      toolCaptureSupported: boolean;
      corruptLines: number;
    }
  | { status: "missing"; source: string; path: string }
  | { status: "unsupported"; source: string; reason: string }
  | { status: "unreadable"; source: string; path: string; reason: string }
  | { status: "corrupt"; source: string; path: string; reason: string; corruptLines: number };

export interface ImportReadOptions {
  /** Override the source root directory for testing or targeted imports. */
  sourceDir?: string;
}

export interface ImportAdapter {
  readonly source: string;
  readonly supportsToolCapture: boolean;
  read(opts?: ImportReadOptions): ImportAdapterResult;
}

/**
 * Run every adapter independently. A failure or thrown error in one adapter
 * is captured as `unreadable` so it never hides results or failures from others.
 */
export function runImportAdapters(
  adapters: readonly ImportAdapter[],
  opts: ImportReadOptions = {},
): ImportAdapterResult[] {
  return adapters.map((adapter) => {
    try {
      return adapter.read(opts);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      return {
        status: "unreadable",
        source: adapter.source,
        path: opts.sourceDir ?? "",
        reason,
      };
    }
  });
}
