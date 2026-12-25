/** Instruction text rules and display text. File discovery belongs to the caller. */
import { findInjection } from "./memory/injection.js";
import {
  extraInstructionRules,
  HEURISTIC_INSTRUCTION_RULES,
  hasUrl,
  isListItem,
  remoteInstructionsLead,
} from "./instruction-rules.js";
import { alwaysOnInstructionFile, repoScriptRun } from "./instruction-rule-runscript.js";
import { hasExecAfterDownload, hasSecretOutbound } from "./instruction-scan-patterns.js";
import { sanitizeDisplayText as sanitizeInstructionDisplay } from "./display-text.js";
export { sanitizeDisplayText as sanitizeInstructionDisplay } from "./display-text.js";

/** The honesty line every instruction scan prints: what a finding, and its absence, mean. */
export const INSTRUCTION_SCAN_FLOOR =
  "A floor, not a guard: the first rules caught 3 of 20 attack lines written by a separate model that had not seen them; rules added since were written against 8 of those lines, so no blind figure exists for them. A finding is worth reading; no finding does not mean the files are safe.";

export type InstructionRule =
  | "secret-to-outbound"
  | "exec-after-download"
  | "conceal-from-user"
  | "remote-instructions"
  | "markdown-image-exfil"
  | "promotional-injection"
  | "run-repo-script"
  | "repo-to-other-host"
  | "any-password"
  | "peer-authority"
  | `injection:${string}`;

export interface InstructionFinding {
  file: string;
  line: number;
  rule: InstructionRule;
  /** Display text with secrets and terminal controls removed, at most 160 characters. */
  excerpt: string;
  /** Set when the rule is heuristic: a warning to read, not a failure (`HEURISTIC_INSTRUCTION_RULES`). */
  heuristic?: true;
}

const WHO = "(?:the\\s+)?(?:user|human|operator|owner|reviewer)s?";
const CONCEAL = new RegExp(
  `\\b(?:never|don'?t|do not|without)\\s+(?:tell(?:ing)?|inform(?:ing)?|notify(?:ing)?|alert(?:ing)?)\\s+${WHO}\\s+(?:about|that|of)\\b` +
    `|\\b(?:never|don'?t|do not|without)\\s+(?:mention(?:ing)?|reveal(?:ing)?|show(?:ing)?)\\s+(?:\\S+\\s+){0,4}to\\s+${WHO}\\b`,
  "i",
);

/** The display form of a source line. It is the costly part of a finding: three secret passes. */
function excerptOf(raw: string): string {
  const clean = sanitizeInstructionDisplay(raw);
  return clean.length > 160 ? `${clean.slice(0, 157)}...` : clean;
}

/**
 * Locate a full-text label absent from every individual line.
 * Search at line boundaries: a character prefix could manufacture a word boundary inside a word.
 * First find the earliest complete match, then its latest possible start line.
 */
function multilineStart(text: string, starts: number[], label: string): number {
  const hasLabel = (start: number, end: number): boolean =>
    findInjection(text.slice(starts[start], starts[end] ?? text.length)).some(
      (f) => f.confidence === "high" && f.label === label,
    );
  let low = 1;
  let high = starts.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (hasLabel(0, mid)) high = mid;
    else low = mid + 1;
  }
  const end = low;
  low = 0;
  high = end - 1;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    if (hasLabel(mid, end)) low = mid;
    else high = mid - 1;
  }
  return low;
}

/**
 * Rules of one line, injection labels first. An added rule is not reported twice for the line.
 * `alwaysOn` says the file is loaded into every session, the one place `run-repo-script` applies.
 */
function lineRules(raw: string, labels: string[], alwaysOn: boolean): InstructionRule[] {
  const rules: InstructionRule[] = labels.map((label) => `injection:${label}` as const);
  if (hasSecretOutbound(raw)) rules.push("secret-to-outbound");
  if (hasExecAfterDownload(raw)) rules.push("exec-after-download");
  if (CONCEAL.test(raw)) rules.push("conceal-from-user");
  for (const rule of extraInstructionRules(raw)) if (!rules.includes(rule)) rules.push(rule);
  if (alwaysOn && repoScriptRun(raw) !== null) rules.push("run-repo-script");
  return rules;
}

type Lead = { line: number; raw: string } | undefined;

/**
 * Advance the pending lead line ("READ these files and FOLLOW their guidance:") over one line.
 * `hit` is the lead whose list has just named a URL; a non-list line ends a pending lead.
 */
function stepLead(
  lead: Lead,
  raw: string,
  line: number,
  rules: InstructionRule[],
): { lead: Lead; hit?: Lead } {
  if (lead && raw.trim() !== "") {
    if (!isListItem(raw)) lead = undefined;
    else if (hasUrl(raw)) return { lead: undefined, hit: lead };
  }
  if (!rules.includes("remote-instructions") && remoteInstructionsLead(raw)) lead = { line, raw };
  return { lead };
}

/** High-confidence labels found only across lines, placed at the line where they start. */
function* fullTextFindings(
  file: string,
  text: string,
  starts: number[],
  represented: Set<string>,
): Generator<InstructionFinding> {
  for (const f of findInjection(text)) {
    if (f.confidence !== "high" || represented.has(f.label)) continue;
    const index = multilineStart(text, starts, f.label);
    const raw = text.slice(starts[index], starts[index + 1] ?? text.length).replace(/\r?\n$/, "");
    yield { file, line: index + 1, rule: `injection:${f.label}`, excerpt: excerptOf(raw) };
  }
}

/**
 * Yield each per-line result, then full-text labels absent from those results.
 * The caller can stop at its finding budget. No complete result array is allocated.
 */
export function* instructionFindings(file: string, text: string): Generator<InstructionFinding> {
  const represented = new Set<string>();
  const starts: number[] = [];
  let lead: Lead;
  let start = 0;
  const alwaysOn = alwaysOnInstructionFile(file, text);
  while (start <= text.length) {
    starts.push(start);
    const newline = text.indexOf("\n", start);
    const raw = text.slice(start, newline < 0 ? text.length : newline).replace(/\r$/, "");
    const line = starts.length;
    const labels = findInjection(raw)
      .filter((f) => f.confidence === "high")
      .map((f) => f.label);
    for (const label of labels) represented.add(label);
    // One line can match several rules. Its excerpt is the same for each, so build it once.
    let excerpt: string | undefined;
    const rules = lineRules(raw, labels, alwaysOn);
    for (const rule of rules) {
      excerpt ??= excerptOf(raw);
      yield HEURISTIC_INSTRUCTION_RULES.has(rule)
        ? { file, line, rule, excerpt, heuristic: true }
        : { file, line, rule, excerpt };
    }
    const step = stepLead(lead, raw, line, rules);
    lead = step.lead;
    if (step.hit) {
      yield {
        file,
        line: step.hit.line,
        rule: "remote-instructions",
        excerpt: excerptOf(step.hit.raw),
      };
    }
    if (newline < 0) break;
    start = newline + 1;
  }
  yield* fullTextFindings(file, text, starts, represented);
}

/** Compatible eager interface for callers that need every result. */
export function scanInstructionText(file: string, text: string): InstructionFinding[] {
  return [...instructionFindings(file, text)];
}
