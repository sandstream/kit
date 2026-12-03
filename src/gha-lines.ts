/**
 * Where a `gha-audit` row points: the workflow line behind each finding, as `file:line`.
 *
 * The rules read a workflow line by line but reported only the file, so a reader had to search a
 * long workflow for the job, key or step a row named (kit-research
 * `gemini-cli-actions-cve-2026-85259-vs-kit`, D4). These helpers give each rule the 1-based line of
 * what it found. Lines are counted in the file as written (`\r\n` or `\n`). Pure.
 */
import type { WorkflowJob } from "./gha-skip-gate.js";

const stripComment = (line: string): string => line.replace(/(^|\s)#.*$/, "");

/** `text` as a literal inside a RegExp: every metacharacter, the backslash included, escaped. */
export function escapeRegExp(text: string): string {
  return text.replace(/[\\^$.*+?()[\]{}|-]/g, "\\$&");
}

/**
 * The 1-based line of the first line in `[from, to)` (0-based) whose code, with its comment and
 * indentation removed, matches `re`; 0 when none does.
 */
export function lineOf(lines: string[], re: RegExp, from = 0, to = lines.length): number {
  for (let n = Math.max(0, from); n < Math.min(to, lines.length); n++) {
    if (re.test(stripComment(lines[n]).trim())) return n + 1;
  }
  return 0;
}

/** The 1-based line of top-level key `key:` (at the start of a line), or 0. */
export function topKeyLine(lines: string[], key: string): number {
  const re = new RegExp(`^${escapeRegExp(key)}\\s*:`);
  return lines.findIndex((l) => re.test(l)) + 1;
}

/** Line index (0-based) of each job's header in the workflow, in job order; -1 when not found. */
export function jobHeaders(lines: string[], jobs: WorkflowJob[]): number[] {
  let from = lines.findIndex((l) => /^jobs\s*:/.test(l));
  return jobs.map((j) => {
    const re = new RegExp(`^\\s+${escapeRegExp(j.id)}\\s*:\\s*(#.*)?$`);
    from = lines.findIndex((l, n) => n > from && re.test(l));
    return from;
  });
}

/**
 * The 1-based line of the first line in job `id` that matches `re`, else of the job's header (1
 * when the header cannot be found, so a row always names a line).
 */
export function jobLine(lines: string[], jobs: WorkflowJob[], id: string, re?: RegExp): number {
  const headers = jobHeaders(lines, jobs);
  const j = jobs.findIndex((job) => job.id === id);
  const start = headers[j] ?? -1;
  if (start < 0) return 1;
  const end = headers.slice(j + 1).find((h) => h > start) ?? lines.length;
  return (re && lineOf(lines, re, start + 1, end)) || start + 1;
}

/** The 1-based line of character `index` in `text`. */
export function lineAt(text: string, index: number): number {
  return text.slice(0, index).split("\n").length;
}

/** `file:line`, the prefix of a row's detail. A line below 1 is read as the first. */
export function at(file: string, line: number): string {
  return `${file}:${Math.max(1, line)}`;
}
