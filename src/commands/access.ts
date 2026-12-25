// `kit access [--github] [--json]`: who and what has privileged access, and what kit did not read.
import { readAccess, type AccessReport } from "../access-report.js";
import { sanitizeDisplayText } from "../display-text.js";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";

const HEADINGS: [AccessReport["entries"][number]["kind"], string][] = [
  ["person", "People"],
  ["agent", "Agents that act without asking"],
  ["mcp-server", "MCP servers"],
  ["approval", "Live approvals"],
  ["workflow", "Workflow jobs"],
];

export function renderAccess(report: AccessReport): string {
  const lines = [`${c.bold}Privileged access kit can see${c.reset} ${report.at.slice(0, 16)} UTC`];
  for (const [kind, heading] of HEADINGS) {
    const entries = report.entries.filter((e) => e.kind === kind);
    if (entries.length === 0) continue;
    lines.push("", `${c.bold}${heading}${c.reset} (${entries.length})`);
    for (const e of entries) {
      lines.push(`  ${sanitizeDisplayText(e.who)}: ${sanitizeDisplayText(e.has)}`);
      lines.push(`    ${c.dim}${sanitizeDisplayText(e.source)}${c.reset}`);
    }
  }
  if (report.entries.length === 0) lines.push("", "  Nothing found in what was read.");
  lines.push("", `${c.bold}Not read${c.reset}`);
  for (const what of report.notRead) lines.push(`  - ${sanitizeDisplayText(what)}`);
  return lines.join("\n");
}

export async function cmdAccess(): Promise<boolean> {
  const args = process.argv.slice(3);
  const report = await readAccess(process.cwd(), { github: hasFlag(args, "--github") });
  console.log(hasFlag(args, "--json") ? JSON.stringify(report, null, 2) : renderAccess(report));
  return true;
}
