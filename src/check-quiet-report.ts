/**
 * The default `kit check` report: failures, then warnings, then one line counting the checks that
 * could not run. Passing rows are not printed; `kit check --verbose` prints every table as before.
 *
 * Measured before (kit-research `human-needs-genie-needs-vs-kit`, A5): on kit's own repository the
 * report was 212 lines with the summary at line 146, and a 7-line fixture printed 140 lines. Most
 * of it was passing rows and skips, which a reader scrolls past to find the few that need them.
 *
 * Rendered from the same rows `kit check --json` reports (`checkRunToJsonChecks`), so the default
 * and the JSON document cannot disagree about which rows failed. `--json` itself is not touched.
 */
import type { JsonCheck } from "./cli-checks-shared.js";
import { c } from "./utils/colors.js";
import { hasFlag } from "./utils/flags.js";

/**
 * Prints every table, passes and skips included. Read here, not in commands/check.ts: the flag
 * table generator scans the modules a command imports directly, and `kit setup` imports check.ts,
 * so a literal there would make `--verbose` an accepted flag of every verb that runs the check.
 */
export const VERBOSE_FLAG = "--verbose";

/** True when the argv asks for the full report. */
export function verboseReport(argv: readonly string[]): boolean {
  return hasFlag(argv, "--verbose");
}

const LABELS: Record<string, string> = {
  tools: "Tools",
  services: "Services",
  secrets: "Secrets",
  skills: "Skills",
  hooks: "Git Hooks",
  "web-search": "Web Search",
  deploy: "Deploy",
  lock: "Lock Files",
  security: "Security",
  tests: "Tests",
};

const MAX_FILES = 5;

const label = (category: string): string => LABELS[category] ?? category;

/**
 * Rows of one category with the same detail and remedy collapse into one line: eight tools that
 * are "not installed" read as one line naming the eight, not eight lines saying the same thing.
 * A row that lists files keeps its own line, since its files are the point.
 */
function collapse(rows: readonly JsonCheck[]): JsonCheck[][] {
  const groups = new Map<string, JsonCheck[]>();
  rows.forEach((r, i) => {
    const key = r.files?.length
      ? `#${i}`
      : JSON.stringify([r.category, r.detail, r.suggestion ?? ""]);
    groups.set(key, [...(groups.get(key) ?? []), r]);
  });
  return [...groups.values()];
}

function printGroup(icon: string, group: readonly JsonCheck[]): void {
  const first = group[0];
  const names =
    group.length === 1 ? first.name : `${group.length}: ${group.map((r) => r.name).join(", ")}`;
  const severity = first.severity ? ` ${c.dim}[${first.severity}]${c.reset}` : "";
  console.log(
    `  ${icon} ${c.bold}${label(first.category)}${c.reset}  ${names}  ${c.gray}${first.detail}${c.reset}${severity}`,
  );
  const files = first.files ?? [];
  for (const f of files.slice(0, MAX_FILES)) console.log(`    ${c.dim}• ${f}${c.reset}`);
  if (files.length > MAX_FILES) {
    console.log(`    ${c.dim}... and ${files.length - MAX_FILES} more file(s)${c.reset}`);
  }
  if (first.suggestion) console.log(`    ${c.yellow}${first.suggestion}${c.reset}`);
}

function printSection(title: string, icon: string, rows: readonly JsonCheck[]): void {
  if (rows.length === 0) return;
  console.log(`${c.bold}${title} (${rows.length})${c.reset}`);
  for (const group of collapse(rows)) printGroup(icon, group);
  console.log();
}

/** Failures, then warnings, then the count of checks that could not run. */
export function printQuietRows(rows: readonly JsonCheck[]): void {
  printSection(
    "Failures",
    `${c.red}✗${c.reset}`,
    rows.filter((r) => r.status === "fail"),
  );
  printSection(
    "Warnings",
    `${c.yellow}!${c.reset}`,
    rows.filter((r) => r.status === "warn"),
  );
  const skipped = rows.filter((r) => r.status === "skip").length;
  if (skipped > 0) {
    const checks = skipped === 1 ? "1 check" : `${skipped} checks`;
    console.log(
      `${c.dim}${checks} could not run here — \`kit check --verbose\` lists them${c.reset}`,
    );
    console.log();
  }
}

export interface StepTiming {
  label: string;
  ms: number;
}

/** Print per-dimension timings slowest first for `kit check --verbose`. */
export function printStepTimings(timings: readonly StepTiming[]): void {
  if (timings.length === 0) return;
  const sorted = [...timings].sort((a, b) => b.ms - a.ms);
  const width = Math.max(...sorted.map((t) => t.label.length));
  console.log(`${c.bold}Timings (slowest first)${c.reset}`);
  for (const t of sorted) {
    const secs = `${(t.ms / 1000).toFixed(2)}s`.padStart(8);
    console.log(`  ${t.label.padEnd(width)}  ${c.dim}${secs}${c.reset}`);
  }
  console.log();
}
