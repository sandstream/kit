/**
 * `kit insight commands`: which kit commands each agent ran itself, read from the local memory index.
 * The text holds counts and kit's own command names only, so a person can paste it to someone else.
 */
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import {
  commandsNamedIn,
  computeCommands,
  readCallRows,
  type CallRow,
  type HarnessCommands,
} from "../insight/commands.js";
import { isInsideTree } from "../secrets-incident-key.js";

const INSTRUCTION_FILE: Record<string, string> = { "claude-code": "CLAUDE.md", codex: "AGENTS.md" };

export interface CommandsReport {
  scope: "project" | "all";
  harnesses: Record<
    string,
    HarnessCommands & { namedButNotRun?: { file: string; commands: string[] } }
  >;
  /** Commands no agent ran, hook protocols left out. */
  neverRun: string[];
  commandCount: number;
}

/** The nearest folder with a `.git`, else the folder itself. */
function projectRoot(from: string): string {
  for (let dir = resolve(from); ; dir = dirname(dir)) {
    if (existsSync(join(dir, ".git"))) return dir;
    if (dirname(dir) === dir) return resolve(from);
  }
}

/** Rows of sessions that worked in `root`. */
function inProject(rows: CallRow[], root: string): CallRow[] {
  const seen = new Map<string, boolean>();
  return rows.filter((row) => {
    if (!row.cwd) return false;
    let inside = seen.get(row.cwd);
    if (inside === undefined) seen.set(row.cwd, (inside = isInsideTree(row.cwd, root)));
    return inside;
  });
}

export function buildReport(
  rows: CallRow[],
  audience: Readonly<Record<string, string>>,
  root: string | undefined,
): CommandsReport {
  const known = new Set(Object.keys(audience));
  const chosen = Object.keys(audience).filter((verb) => audience[verb] !== "harness");
  const harnesses: CommandsReport["harnesses"] = computeCommands(
    root ? inProject(rows, root) : rows,
    known,
  );
  const ran = new Set(Object.values(harnesses).flatMap((h) => Object.keys(h.commands)));
  for (const [harness, file] of Object.entries(INSTRUCTION_FILE)) {
    const entry = harnesses[harness];
    const path = root && join(root, file);
    if (!entry || !path || !existsSync(path)) continue;
    const named = commandsNamedIn(readFileSync(path, "utf8"), new Set(chosen));
    entry.namedButNotRun = { file, commands: named.filter((verb) => !entry.commands[verb]) };
  }
  return {
    scope: root ? "project" : "all",
    harnesses,
    neverRun: chosen.filter((verb) => !ran.has(verb)).sort(),
    commandCount: chosen.length,
  };
}

function printHarness(name: string, h: CommandsReport["harnesses"][string]): void {
  console.log(`  ${c.bold}${name}${c.reset}  ${h.sessions} session(s)`);
  if (!h.captured) {
    console.log("    unknown: kit does not store this agent's shell calls");
    return;
  }
  const runs = Object.entries(h.commands).map(([verb, n]) => `${verb} ${n}`);
  console.log(
    `    ran kit in ${h.sessionsWithKit} of them: ${runs.join(", ") || "no kit command"}`,
  );
  if (h.notACommand > 0)
    console.log(`    called ${h.notACommand} time(s) with a word that is no kit command`);
  if (h.unreadCalls > 0)
    console.log(
      `    ${h.unreadCalls} of ${h.shellCalls} shell call(s) could not be read, so these are at least`,
    );
  const missed = h.namedButNotRun;
  if (missed && missed.commands.length > 0)
    console.log(`    named in ${missed.file} but not run: ${missed.commands.join(", ")}`);
}

function printReport(report: CommandsReport): void {
  const where = report.scope === "project" ? "this project" : "every indexed project";
  console.log(`${c.bold}kit insight commands${c.reset}: kit commands that agents ran, ${where}`);
  for (const [name, h] of Object.entries(report.harnesses)) printHarness(name, h);
  console.log(
    `  not run by any agent: ${report.neverRun.length} of ${report.commandCount} commands (--json names them)`,
  );
  console.log(
    `  ${c.dim}Counts the calls an agent made itself, in sessions that \`kit memory index\` has read. Calls made by hooks are not counted; \`kit usage\` shows what the gates refused. A command that was not run may not have been needed.${c.reset}`,
  );
}

export async function insightCommands(): Promise<boolean> {
  const { openMemoryDbReadOnly, getMemoryDbPath } = await import("../memory/db.js");
  const { COMMAND_AUDIENCE } = await import("../cli.js");
  const db = statSync(getMemoryDbPath(), { throwIfNoEntry: false })
    ? openMemoryDbReadOnly()
    : undefined;
  try {
    const root = hasFlag(process.argv, "--all") ? undefined : projectRoot(process.cwd());
    const report = buildReport(db ? readCallRows(db) : [], COMMAND_AUDIENCE, root);
    const skipped = Object.keys(report.harnesses).length === 0;
    if (hasFlag(process.argv, "--json")) {
      const reason = skipped ? { reason: "no indexed sessions" } : {};
      console.log(JSON.stringify({ skipped, ...reason, ...report }, null, 2));
    } else if (skipped) {
      const hint = root ? " Use `--all` for every project." : "";
      console.log(
        `${c.bold}kit insight commands${c.reset}: no indexed sessions here. Run \`kit memory index\` first.${hint}`,
      );
    } else printReport(report);
    return true;
  } finally {
    db?.close();
  }
}
