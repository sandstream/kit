// `kit triage instructions [path]`: read a repository's agent instruction files before an agent does.
import { lstatSync } from "node:fs";
import { resolve } from "node:path";
import { c } from "../utils/colors.js";
import { hasFlag } from "../utils/flags.js";
import { filesReadPhrase, scanInstructions, type InstructionScan } from "../instruction-scan.js";
import { INSTRUCTION_SCAN_FLOOR, sanitizeInstructionDisplay } from "../instruction-scan-text.js";
import { unreadRuleDirs } from "../agent-unread-surfaces.js";

const NOT_READ =
  "In README files (here, in .github/ and in docs/) only passages addressed to AI agents are read: install lines written for people (`curl … | sh`) would be false positives.";

/** Other harnesses' rule folders present here and not read: named, not a finding, and the scan is incomplete. */
function notReadHere(scan: InstructionScan, isDir: boolean): string[] {
  return isDir ? unreadRuleDirs(scan.root) : [];
}

/** Findings that fail the command: every one but a heuristic rule's, which is a warning to read. */
function failingFindings(scan: InstructionScan): InstructionScan["findings"] {
  return scan.findings.filter((f) => !f.heuristic);
}

/** A finding's report line: a heuristic rule's is a warning (`!`), every other one a failure. */
function findingLine(f: InstructionScan["findings"][number]): string {
  return f.heuristic
    ? `  ${c.yellow}!${c.reset} ${f.file}:${f.line} [${f.rule}, heuristic] ${f.excerpt}`
    : `  ${c.red}✗${c.reset} ${f.file}:${f.line} [${f.rule}] ${f.excerpt}`;
}

/** The verdict of a complete scan: failing findings, then heuristic warnings. */
function completeVerdict(scan: InstructionScan): string {
  const failing = failingFindings(scan).length;
  const warnings = scan.findings.length - failing;
  const warned = warnings ? `, ${warnings} heuristic warning(s)` : "";
  if (failing) return `${c.red}${failing} finding(s)${c.reset}${warned}`;
  return `${warnings ? c.yellow : c.green}no finding${warned}${c.reset}`;
}

/** A folder scan reads a README in part; one named on the command line is read whole. */
function render(scan: InstructionScan, present: string[], isDir: boolean): void {
  console.log(`${c.bold}kit triage instructions${c.reset}: ${scan.root}`);
  if (scan.files.length === 0 && scan.complete) {
    console.log(
      `  ${c.dim}no agent instruction files found (CLAUDE.md, AGENTS.md, SKILL.md, …)${c.reset}`,
    );
  }
  for (const f of scan.findings) console.log(findingLine(f));
  for (const u of scan.unread)
    console.log(
      `  ${c.yellow}!${c.reset} ${u}: not read (unavailable, not a regular file, over 1 MB, or finding limit reached)`,
    );
  for (const gap of scan.coverageGaps)
    console.log(`  ${c.yellow}!${c.reset} ${gap.path}: incomplete (${gap.reason})`);
  for (const o of scan.outsideRoot)
    console.log(
      `  ${c.dim}i ${o.file}: read through a link to outside the scanned folder (${o.target})${c.reset}`,
    );
  const verdict = !scan.complete
    ? `${c.red}incomplete scan (${scan.findings.length} finding(s))${c.reset}`
    : completeVerdict(scan);
  console.log(`\n  ${filesReadPhrase(scan, "instruction file(s)")}: ${verdict}.`);
  console.log(`  ${c.dim}${INSTRUCTION_SCAN_FLOOR}${isDir ? ` ${NOT_READ}` : ""}${c.reset}`);
  if (present.length > 0)
    console.log(`  ${c.yellow}!${c.reset} present here and not read: ${present.join(", ")}`);
}

function displayScan(scan: InstructionScan): InstructionScan {
  return {
    ...scan,
    root: sanitizeInstructionDisplay(scan.root),
    files: scan.files.map(sanitizeInstructionDisplay),
    companions: scan.companions.map(sanitizeInstructionDisplay),
    readmes: scan.readmes.map(sanitizeInstructionDisplay),
    unread: scan.unread.map(sanitizeInstructionDisplay),
    findings: scan.findings.map((finding) => ({
      ...finding,
      file: sanitizeInstructionDisplay(finding.file),
      excerpt: sanitizeInstructionDisplay(finding.excerpt),
    })),
    coverageGaps: scan.coverageGaps.map((gap) => ({
      ...gap,
      path: sanitizeInstructionDisplay(gap.path),
    })),
    outsideRoot: scan.outsideRoot.map((o) => ({
      file: sanitizeInstructionDisplay(o.file),
      target: sanitizeInstructionDisplay(o.target),
    })),
  };
}

/** Succeed only when coverage is complete and no finding but a heuristic warning exists. */
export async function cmdTriageInstructions(args: string[]): Promise<boolean> {
  const json = hasFlag(args, "--json");
  const target = resolve(args.find((a) => !a.startsWith("--")) ?? ".");
  let isDir: boolean;
  try {
    isDir = lstatSync(target).isDirectory();
  } catch {
    console.error(`kit triage instructions: ${sanitizeInstructionDisplay(target)} cannot be read`);
    return false;
  }
  const scanned = scanInstructions(target, isDir);
  const present = notReadHere(scanned, isDir);
  // `complete` means every instruction file kit recognises here was read: a harness rule folder
  // that is present and not read leaves the scan incomplete (kit-research `open-factory-spec-vs-kit`).
  const scan = { ...scanned, complete: scanned.complete && present.length === 0 };
  const display = displayScan(scan);
  if (json)
    console.log(
      JSON.stringify(
        { ...display, notRead: isDir ? NOT_READ : undefined, presentNotRead: present },
        null,
        2,
      ),
    );
  else render(display, present, isDir);
  return scan.complete && failingFindings(scan).length === 0;
}
