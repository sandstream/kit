// `kit triage clone [dir]`: what a freshly cloned tree runs on its own, before an editor or agent opens it.
import { statSync } from "node:fs";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { sanitizeDisplayText } from "../display-text.js";
import {
  cloneExitCode,
  triageClone,
  type CloneReport,
  type ScriptRef,
  type Surface,
} from "../triage-clone.js";

const show = (s: string) => sanitizeDisplayText(s);

function scriptLine(ref: ScriptRef): string {
  const size = ref.size === null ? "" : `  ${ref.size.toLocaleString("en-US")} bytes`;
  const mark = ref.state === "ok" ? "" : `  ${c.yellow}${ref.state}${c.reset}`;
  return `      runs:    ${show(ref.path)}${size}${mark}`;
}

function surfaceLines(s: Surface): string[] {
  const kind = s.kind === "asks" ? " (asks the agent)" : s.kind === "ci" ? " (on GitHub)" : "";
  return [
    `  ${c.bold}${s.harness}${c.reset}  ${show(s.file)}  ${c.dim}${show(s.trigger)}${kind}${c.reset}`,
    `      command: ${show(s.command)}`,
    ...s.scripts.map(scriptLine),
  ];
}

function historyLine(r: CloneReport): string {
  const h = r.history;
  if (h.status === "not-a-git-repo") return "History: not a git repository (no .git), not read";
  if (h.status === "unavailable") return "History: not read (git log failed or was skipped)";
  const shallow = h.status === "shallow" ? ", shallow clone: older commits not present" : "";
  return `History: newest ${h.commits} commit(s) read${shallow}`;
}

/** The report as terminal lines. */
export function cloneReportLines(r: CloneReport): string[] {
  const lines = [
    `${c.bold}kit triage clone${c.reset}: ${show(r.dir)}`,
    `${c.dim}What runs on its own when an editor or agent opens this tree. Nothing here was run.${c.reset}\n`,
  ];
  if (r.surfaces.length === 0) lines.push("  no auto-run surface found");
  else lines.push(`Auto-run surfaces (${r.surfaces.length}):`);
  for (const s of r.surfaces) lines.push(...surfaceLines(s));
  lines.push("", historyLine(r));
  if (r.warnings.length > 0) lines.push(`\n${c.yellow}Warnings (${r.warnings.length}):${c.reset}`);
  for (const w of r.warnings)
    lines.push(`  ${c.yellow}⚠${c.reset} ${w.signature}: ${show(w.detail)}`);
  lines.push(`\n${c.dim}Not read: ${r.notRead.join("; ")}.${c.reset}`);
  lines.push(`\n→ ${r.next}`);
  return lines;
}

function isDirectory(dir: string): boolean {
  try {
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

/** `kit triage clone [dir] [--json]`; exit 0 with no warning, 1 with any. */
export async function cmdTriageClone(args: string[]): Promise<boolean> {
  const json = hasFlag(args, "--json");
  const dir = resolve(args.find((a) => !a.startsWith("-")) ?? ".");
  if (!isDirectory(dir)) {
    console.error(`${c.red}kit triage clone: not a directory: ${show(dir)}${c.reset}`);
    return false;
  }
  const report = triageClone(dir);
  if (json) console.log(JSON.stringify(report, null, 2));
  else for (const line of cloneReportLines(report)) console.log(line);
  return cloneExitCode(report) === 0;
}
