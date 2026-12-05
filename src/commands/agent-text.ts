// `kit agent-text [--json]`: the agent-facing text in this repository, per file and per harness,
// with bytes and the bytes repeated across files (src/agent-text.ts). Read-only, no model;
// what the text claims is for a reader to judge.
import { agentText, type AgentTextReport } from "../agent-text.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";

const n = (value: number) => value.toLocaleString("en-US");

function pad(text: string, width: number): string {
  return text.length >= width ? text : text + " ".repeat(width - text.length);
}

function printFiles(report: AgentTextReport): void {
  const width = Math.min(48, Math.max(4, ...report.files.map((f) => f.path.length)));
  console.log(`  ${pad("bytes", 9)}${pad("shared", 9)}${pad("file", width + 2)}read by`);
  for (const f of report.files) {
    const marks = [f.symlink ? "symlink" : "", f.unread ? `not read: ${f.unread}` : ""]
      .filter(Boolean)
      .join(", ");
    const note = marks ? `  ${c.yellow}(${marks})${c.reset}` : "";
    console.log(
      `  ${pad(n(f.bytes), 9)}${pad(n(f.sharedBytes), 9)}${pad(f.path, width + 2)}${c.dim}${f.kind}: ${f.harnesses.join(", ")}${c.reset}${note}`,
    );
  }
}

function printHarnesses(report: AgentTextReport): void {
  console.log(`\n  By harness: files, bytes, and bytes it loads more than once`);
  const width = Math.max(...report.harnesses.map((h) => h.harness.length));
  for (const h of report.harnesses) {
    const repeated = h.repeatedBytes > 0 ? `${c.yellow}${n(h.repeatedBytes)}${c.reset}` : "0";
    console.log(
      `    ${pad(h.harness, width + 2)}${pad(`${h.files} file(s)`, 12)}${pad(`${n(h.bytes)} B`, 12)}repeated ${repeated} B`,
    );
  }
}

function printSummary(report: AgentTextReport): void {
  const { totals } = report;
  console.log(
    `\n  ${n(totals.files)} file(s), ${n(totals.bytes)} B; ${n(totals.repeatedBytes)} B repeat a line already in another file (lines of ${report.minSharedLineBytes}+ bytes).`,
  );
  for (const group of report.identical)
    console.log(`  ${c.yellow}Identical:${c.reset} ${group.join(" = ")}`);
  if (report.coverageGaps.length > 0) {
    const gaps = report.coverageGaps.map((g) => `${g.path} (${g.reason})`).join(", ");
    console.log(`  ${c.yellow}Not walked, so this list may be short:${c.reset} ${gaps}`);
  }
  console.log(`  ${c.dim}Harnesses covered: ${report.coveredHarnesses.join(", ")}.${c.reset}`);
  console.log(
    `  ${c.dim}Bytes and copies only: whether a line is needed, and what it claims, is for a reader to judge.${c.reset}`,
  );
}

export async function cmdAgentText(): Promise<boolean> {
  const report = agentText(process.cwd());
  if (hasFlag(process.argv, "--json")) {
    console.log(JSON.stringify(report, null, 2));
    return true;
  }
  console.log(`${c.bold}Agent-facing text${c.reset}\n`);
  if (report.files.length === 0) {
    console.log(`  No agent-facing file found.`);
  } else {
    printFiles(report);
    printHarnesses(report);
  }
  printSummary(report);
  return true;
}
