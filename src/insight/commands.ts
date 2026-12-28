/**
 * Which kit commands an agent ran itself, per harness, from the tool calls in the memory index.
 * Calls made by hooks are not in a transcript's tool calls, so they are not counted here.
 * Pure over its rows: no transcript parsing, no network, no model call. Equal rows give equal output.
 */
import type { DatabaseSync } from "node:sqlite";
import { splitHeredocs } from "../install-gate-heredoc.js";
import { SHELLS } from "../install-gate-hooks.js";
import { segmentWords } from "../install-gate-irreversible.js";
import { substitutionBodies } from "../install-gate-substitutions.js";
import { shellSegments } from "../install-gate-words.js";
import { splitLeadingGlobalFlags } from "../utils/flags.js";

/** Harnesses whose shell calls `kit memory index` stores. For any other, a count would be a guess. */
const CAPTURED_HARNESSES = ["claude-code", "codex"] as const;

export interface CallRow {
  sessionId: string;
  harness: string;
  tool: string;
  input: string | null;
  cwd: string | null;
}

export interface HarnessCommands {
  sessions: number;
  /** False: this harness's shell calls are not stored, so nothing is known about its commands. */
  captured: boolean;
  shellCalls: number;
  /** Shell calls whose command could not be read (a dispatch wrapper, or an unknown shape). */
  unreadCalls: number;
  sessionsWithKit: number;
  /** Command name to number of runs, most run first. */
  commands: Record<string, number>;
  /** Words after `kit` that are no kit command: a guess by the agent, or a newer or older kit. */
  notACommand: number;
}

const SHELL_TOOL =
  /^(?:Bash|PowerShell|(?:functions\.)?(?:shell|shell_command|exec_command|local_shell))$/;
/** Codex wrappers whose nested calls are code, not a command line. */
const DISPATCH_TOOL = /^(?:(?:functions\.)?(?:exec|parallel)|multi_tool_use\.parallel)$/;
const MAX_DEPTH = 4;
/** Shown for `kit --help`, `kit --version` and `kit` alone. */
const FLAGS_ONLY = "(no command)";

/** The command line of a shell call: null when the tool is no shell, undefined when unreadable. */
export function shellCommandOf(tool: string, input: string | null): string | null | undefined {
  if (DISPATCH_TOOL.test(tool)) return undefined;
  if (!SHELL_TOOL.test(tool)) return null;
  let parsed: { command?: unknown; cmd?: unknown } | null;
  try {
    parsed = JSON.parse(input ?? "") as typeof parsed;
  } catch {
    return undefined;
  }
  const command = parsed?.command ?? parsed?.cmd;
  if (typeof command === "string") return command;
  if (!Array.isArray(command) || !command.every((w) => typeof w === "string")) return undefined;
  // Codex: ["bash", "-lc", "<command line>"].
  return /^-[a-z]*c$/.test(command[1] ?? "") ? command[2] : command.join(" ");
}

const baseName = (word: string): string =>
  word.replace(/^.*[/\\]/, "").replace(/\.(?:cmd|exe)$/i, "");

/** The words after one runner (`timeout 60`, `npx -y`, `env`), or null when there is none in front. */
function afterRunner(words: string[]): string[] | null {
  const head = baseName(words[0] ?? "");
  if (/^(?:time|command|env)$/.test(head)) return words.slice(1);
  if (head === "timeout") return words.slice(words.findIndex((w) => /^\d/.test(w)) + 1 || 1);
  if (!/^(?:npx|pnpx|bunx)$/.test(head)) return null;
  const at = words.findIndex((w, i) => i > 0 && !w.startsWith("-"));
  return at < 0 ? [] : words.slice(at);
}

/** Drop the runners, and the variables they set, in front of the program. */
function withoutRunner(words: string[]): string[] {
  let rest = words;
  for (let next = afterRunner(rest); next; next = afterRunner(rest)) {
    const program = next.findIndex((w) => !/^[A-Za-z_]\w*=/.test(w));
    rest = program < 0 ? [] : next.slice(program);
  }
  return rest;
}

/**
 * `line` without its '…' parts, which the shell never expands. The gate reads substitutions in them
 * anyway, since reading more only blocks more; a count must not.
 */
function withoutSingleQuoted(line: string): string {
  let out = "";
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === "\\") out += ch + (line[++i] ?? "");
    else if (ch === "'" && !inDouble) {
      const end = line.indexOf("'", i + 1);
      if (end < 0) return out;
      i = end;
    } else {
      if (ch === '"') inDouble = !inDouble;
      out += ch;
    }
  }
  return out;
}

/** The kit calls of one simple command: its own, or those in the text it hands to a shell. */
function segmentCalls(segment: string, depth: number): string[] {
  const words = withoutRunner(segmentWords(segment));
  const head = baseName(words[0] ?? "");
  if (SHELLS.has(head)) {
    const flag = words.findIndex((w) => /^-[a-z]*c$/.test(w));
    return flag > 0 ? kitCalls(words[flag + 1] ?? "", depth + 1) : [];
  }
  if (!/^(?:kit|sandstream-kit(?:@.+)?)$/.test(head)) return [];
  const verb = splitLeadingGlobalFlags(words.slice(1)).rest[0] ?? "";
  return [verb.startsWith("-") ? "" : verb];
}

/** The word after `kit` for each kit call in a command line, "" for `kit` alone or with flags only. */
export function kitCalls(command: string, depth = 0): string[] {
  if (depth > MAX_DEPTH) return [];
  // A here-document's body is text here; a call inside one that the shell expands is not counted.
  const line = depth === 0 ? splitHeredocs(command).command : command;
  const bodies = substitutionBodies(withoutSingleQuoted(line));
  return [
    ...shellSegments(line).flatMap((segment) => segmentCalls(segment, depth)),
    ...bodies.flatMap((body) => kitCalls(body, depth + 1)),
  ];
}

function harnessCommands(
  harness: string,
  rows: CallRow[],
  known: ReadonlySet<string>,
): HarnessCommands {
  const runs = new Map<string, number>();
  const captured = (CAPTURED_HARNESSES as readonly string[]).includes(harness);
  const shell = (captured ? rows : [])
    .map((row) => ({ session: row.sessionId, command: shellCommandOf(row.tool, row.input) }))
    .filter((call) => call.command !== null);
  const calls = shell.flatMap(({ session, command }) =>
    kitCalls(command ?? "").map((verb) => ({ session, verb })),
  );
  const isKnown = (verb: string) => verb === "" || known.has(verb);
  for (const { verb } of calls.filter((call) => isKnown(call.verb)))
    runs.set(verb || FLAGS_ONLY, (runs.get(verb || FLAGS_ONLY) ?? 0) + 1);
  const sorted = [...runs].sort(([a, n], [b, m]) => m - n || (a < b ? -1 : 1));
  return {
    sessions: new Set(rows.map((r) => r.sessionId)).size,
    captured,
    shellCalls: shell.length,
    unreadCalls: shell.filter((call) => call.command === undefined).length,
    notACommand: calls.filter((call) => !isKnown(call.verb)).length,
    sessionsWithKit: new Set(calls.map((call) => call.session)).size,
    commands: Object.fromEntries(sorted),
  };
}

/** Group the rows by harness and count each one's kit commands. */
export function computeCommands(
  rows: CallRow[],
  known: ReadonlySet<string>,
): Record<string, HarnessCommands> {
  const byHarness = new Map<string, CallRow[]>();
  for (const row of rows) {
    const list = byHarness.get(row.harness);
    if (list) list.push(row);
    else byHarness.set(row.harness, [row]);
  }
  return Object.fromEntries(
    [...byHarness]
      .sort(([a], [b]) => (a < b ? -1 : 1))
      .map(([harness, list]) => [harness, harnessCommands(harness, list, known)]),
  );
}

/** The kit commands that an instruction file names in backticks, sorted. */
export function commandsNamedIn(text: string, known: ReadonlySet<string>): string[] {
  const named = [...text.matchAll(/`kit ([a-z][a-z-]*)/g)].map((m) => m[1]!);
  return [...new Set(named)].filter((verb) => known.has(verb)).sort();
}

/**
 * One row per tool call, and one with an empty tool for a session that has none, so that a harness
 * without stored calls still shows up. Calls that a gate denied did not run and are left out.
 */
export function readCallRows(db: DatabaseSync): CallRow[] {
  return db
    .prepare(
      `SELECT m.session_id AS sessionId, COALESCE(s.harness, 'claude-code') AS harness,
              COALESCE(t.tool_name, '') AS tool, t.tool_input AS input, m.cwd AS cwd
         FROM messages m
         LEFT JOIN sessions s ON s.session_id = m.session_id
         LEFT JOIN tool_uses t ON t.message_uuid = m.uuid AND t.session_id = m.session_id
                              AND t.outcome <> 'denied'
        ORDER BY m.id, t.id`,
    )
    .all() as unknown as CallRow[];
}
