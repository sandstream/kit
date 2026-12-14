/**
 * Shadow-mode policy replay for `kit gate-bash` (ADR-0001 deterministic evaluation).
 *
 * Reads historical shell commands from `.kit-audit.jsonl`, agent hook transcripts, or a plain
 * JSONL command corpus and evaluates every command through `decideBashGate` under both baseline
 * and candidate settings — without ever executing a command.
 */
import {
  decideBashGate,
  extractCommandsFromHookPayload,
  type BashGateVerdict,
} from "./install-gate.js";
import type { GateDeps } from "./triage-gate.js";

export type ReplayUntriagedMode = "notice" | "deny";

export interface ReplayEntry {
  line: number;
  command: string;
}

export interface ExtractReplayResult {
  entries: ReplayEntry[];
  skippedLines: number;
}

export interface GateReplayOptions {
  cwd?: string;
  baselineUntriagedScripts?: ReplayUntriagedMode;
  candidateUntriagedScripts?: ReplayUntriagedMode;
  candidateDenyPatterns?: readonly (string | RegExp)[];
  /** Custom triage deps; defaults to deterministic offline pass-through so no network calls occur. */
  deps?: GateDeps;
}

export interface ReplayDiffRow {
  line: number;
  command: string;
  reason: string;
  refusal?: string;
}

export interface GateReplayReport {
  total: number;
  skippedLines: number;
  baseline: { allowed: number; blocked: number };
  candidate: { allowed: number; blocked: number };
  unchanged: number;
  newlyBlocked: ReplayDiffRow[];
  newlyAllowed: ReplayDiffRow[];
}

const OFFLINE_REPLAY_DEPS: GateDeps = {
  runTriage: async (type, target) => ({
    type,
    target,
    passed: true,
    output: "offline shadow replay (triage assumed pass)",
  }),
  recordPass: async () => undefined,
  recordBins: async () => undefined,
};

function commandFromAuditRecord(obj: Record<string, unknown>): string | undefined {
  if (typeof obj.command === "string" && obj.command.trim()) return obj.command;
  const meta = obj.metadata;
  if (meta && typeof meta === "object") {
    const cmd = (meta as Record<string, unknown>).command;
    if (typeof cmd === "string" && cmd.trim()) return cmd;
  }
  const input = obj.input;
  if (input && typeof input === "object") {
    const cmd = (input as Record<string, unknown>).command;
    if (typeof cmd === "string" && cmd.trim()) return cmd;
  }
  return undefined;
}

function commandsFromParsedJson(parsed: unknown): string[] {
  const fromHook = extractCommandsFromHookPayload(parsed);
  if (fromHook.length > 0) return fromHook;
  if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
    const cmd = commandFromAuditRecord(parsed as Record<string, unknown>);
    if (cmd) return [cmd];
  }
  return [];
}

/** Extract Bash commands from JSONL audit logs, hook payloads, or `{ "command": "..." }` lines. */
export function extractReplayCommands(jsonl: string): ExtractReplayResult {
  const entries: ReplayEntry[] = [];
  let skippedLines = 0;
  const lines = jsonl.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      skippedLines++;
      continue;
    }
    const commands = commandsFromParsedJson(parsed);
    if (commands.length === 0) {
      skippedLines++;
      continue;
    }
    for (const command of commands) entries.push({ line: i + 1, command });
  }
  return { entries, skippedLines };
}

function matchedCandidatePattern(
  command: string,
  patterns: readonly (string | RegExp)[] | undefined,
): string | undefined {
  if (!patterns || patterns.length === 0) return undefined;
  const lower = command.toLowerCase();
  for (const pat of patterns) {
    if (typeof pat === "string") {
      if (pat.length > 0 && lower.includes(pat.toLowerCase())) return pat;
    } else if (pat.test(command)) {
      return pat.source;
    }
  }
  return undefined;
}

function verdictReason(v: BashGateVerdict): { reason: string; refusal?: string } {
  return v.block ? { reason: v.reason ?? "blocked", refusal: v.refusal } : { reason: "allowed" };
}

async function evaluateEntry(
  entry: ReplayEntry,
  opts: GateReplayOptions,
  deps: GateDeps,
): Promise<{ baseBlocked: boolean; candBlocked: boolean; row: ReplayDiffRow }> {
  const baseMode = opts.baselineUntriagedScripts ?? "notice";
  const candMode = opts.candidateUntriagedScripts ?? baseMode;
  const baseVerdict = await decideBashGate(entry.command, deps, opts.cwd, baseMode);
  const patternHit = matchedCandidatePattern(entry.command, opts.candidateDenyPatterns);
  if (patternHit) {
    return {
      baseBlocked: baseVerdict.block,
      candBlocked: true,
      row: {
        line: entry.line,
        command: entry.command,
        reason: `candidate deny pattern matched: ${patternHit}`,
        refusal: "candidate policy",
      },
    };
  }
  const candVerdict =
    candMode === baseMode
      ? baseVerdict
      : await decideBashGate(entry.command, deps, opts.cwd, candMode);
  const info = candVerdict.block ? verdictReason(candVerdict) : verdictReason(baseVerdict);
  return {
    baseBlocked: baseVerdict.block,
    candBlocked: candVerdict.block,
    row: { line: entry.line, command: entry.command, ...info },
  };
}

/** Replay commands through `decideBashGate` under baseline vs candidate settings without running them. */
export async function replayGateCommands(
  entries: readonly ReplayEntry[],
  opts: GateReplayOptions = {},
  skippedLines = 0,
): Promise<GateReplayReport> {
  const deps = opts.deps ?? OFFLINE_REPLAY_DEPS;
  const baseline = { allowed: 0, blocked: 0 };
  const candidate = { allowed: 0, blocked: 0 };
  const newlyBlocked: ReplayDiffRow[] = [];
  const newlyAllowed: ReplayDiffRow[] = [];
  let unchanged = 0;

  for (const entry of entries) {
    const res = await evaluateEntry(entry, opts, deps);
    if (res.baseBlocked) baseline.blocked++;
    else baseline.allowed++;
    if (res.candBlocked) candidate.blocked++;
    else candidate.allowed++;
    if (!res.baseBlocked && res.candBlocked) newlyBlocked.push(res.row);
    else if (res.baseBlocked && !res.candBlocked) newlyAllowed.push(res.row);
    else unchanged++;
  }
  return {
    total: entries.length,
    skippedLines,
    baseline,
    candidate,
    unchanged,
    newlyBlocked,
    newlyAllowed,
  };
}

/** Format a shadow-mode replay report for terminal display. */
export function formatGateReplayReport(report: GateReplayReport): string {
  const lines = [
    `Replayed ${report.total} command(s) (skipped ${report.skippedLines} non-command line(s))`,
    `  baseline : ${report.baseline.allowed} allowed, ${report.baseline.blocked} blocked`,
    `  candidate: ${report.candidate.allowed} allowed, ${report.candidate.blocked} blocked`,
    `  diff     : +${report.newlyBlocked.length} newly blocked, -${report.newlyAllowed.length} newly allowed, ${report.unchanged} unchanged`,
  ];
  for (const row of report.newlyBlocked.slice(0, 20)) {
    lines.push(`  [+BLOCK] line ${row.line}: ${row.command} (${row.reason})`);
  }
  for (const row of report.newlyAllowed.slice(0, 20)) {
    lines.push(`  [-ALLOW] line ${row.line}: ${row.command} (${row.reason})`);
  }
  return lines.join("\n");
}
