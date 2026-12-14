/**
 * `kit security gate-replay` — replay recorded JSONL commands through `gate-bash` in shadow mode
 * to measure candidate policy impact before enforcing.
 */
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
  extractReplayCommands,
  formatGateReplayReport,
  replayGateCommands,
  type ReplayUntriagedMode,
} from "../gate-replay.js";
import { c } from "../utils/colors.js";
import { flagValue, hasFlag } from "../utils/flags.js";

const USAGE =
  "Usage: kit security gate-replay <file.jsonl> [--candidate-untriaged=deny|notice] [--candidate-deny=<substring>] [--json]";

function parseUntriagedMode(raw: string | undefined): ReplayUntriagedMode | undefined | "invalid" {
  if (raw === undefined) return undefined;
  if (raw === "deny" || raw === "notice") return raw;
  return "invalid";
}

function parseDenyPatterns(raw: string | undefined): string[] | "invalid" {
  if (raw === undefined) return [];
  const trimmed = raw.trim();
  if (!trimmed) return "invalid";
  return [trimmed];
}

export async function cmdSecurityGateReplay(argv: readonly string[]): Promise<boolean> {
  const fileArg = argv[4];
  if (!fileArg || fileArg.startsWith("-")) {
    console.error(`${c.red}${USAGE}${c.reset}`);
    return false;
  }
  const candMode = parseUntriagedMode(flagValue(argv, "--candidate-untriaged"));
  if (candMode === "invalid") {
    console.error(
      `${c.red}Invalid --candidate-untriaged value (expected deny or notice)${c.reset}`,
    );
    return false;
  }
  const patterns = parseDenyPatterns(flagValue(argv, "--candidate-deny"));
  if (patterns === "invalid") {
    console.error(`${c.red}Invalid --candidate-deny pattern (must be non-empty)${c.reset}`);
    return false;
  }
  let raw: string;
  try {
    raw = await readFile(resolve(process.cwd(), fileArg), "utf-8");
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`${c.red}Cannot read ${fileArg}: ${msg}${c.reset}`);
    return false;
  }
  const { entries, skippedLines } = extractReplayCommands(raw);
  const report = await replayGateCommands(
    entries,
    {
      cwd: process.cwd(),
      baselineUntriagedScripts: "notice",
      candidateUntriagedScripts: candMode ?? "notice",
      candidateDenyPatterns: patterns,
    },
    skippedLines,
  );
  if (hasFlag(argv, "--json")) console.log(JSON.stringify(report, null, 2));
  else console.log(formatGateReplayReport(report));
  return true;
}
