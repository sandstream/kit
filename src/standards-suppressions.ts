/**
 * Count the comments that switch a check off (`nosemgrep`, `eslint-disable`, `@ts-ignore`,
 * `# noqa`, `kit-ignore`, ...) per file, for the general standards suppression ratchet.
 *
 * Text matching only: no parser, no model (ADR-0001), the same for every language. A marker
 * counts when it starts a comment: it follows a comment opener (`//`, `/*`, `#`, `--`, `<!--`, or
 * the `*` of a block-comment line) with only whitespace between. Prose that names a marker
 * mid-sentence, and a marker inside a string literal, do not count. The string rule tracks `"`,
 * `'` and backtick on one line, and backtick and triple quotes across lines.
 */
import { lstatSync, readFileSync } from "node:fs";
import { extname, join } from "node:path";
import { listProjectFiles } from "./standards-javascript-files.js";

export interface SuppressionMarker {
  /** The scanner the marker switches off. */
  tool: string;
  /** Matches the comment text right after its opener. */
  pattern: RegExp;
}

/** Every suppression marker the ratchet counts, one row per marker spelling. */
export const SUPPRESSION_MARKERS: readonly SuppressionMarker[] = [
  { tool: "semgrep", pattern: /^nosemgrep\b/i },
  { tool: "eslint", pattern: /^eslint-disable(?:-next-line|-line)?\b/ },
  { tool: "typescript", pattern: /^@ts-(?:ignore|expect-error|nocheck)\b/ },
  { tool: "biome", pattern: /^biome-ignore\b/ },
  { tool: "deno", pattern: /^deno-lint-ignore\b/ },
  { tool: "prettier", pattern: /^prettier-ignore\b/ },
  { tool: "coverage", pattern: /^(?:c8|v8|istanbul)\s+ignore\b/ },
  { tool: "flake8/ruff", pattern: /^noqa\b/i },
  { tool: "bandit", pattern: /^nosec\b/ },
  { tool: "mypy", pattern: /^type:\s*ignore\b/ },
  { tool: "pyright", pattern: /^pyright:\s*ignore\b/ },
  { tool: "pylint", pattern: /^pylint:\s*disable\b/ },
  { tool: "clang-tidy/golangci-lint", pattern: /^nolint(?:nextline|begin)?\b/i },
  { tool: "shellcheck", pattern: /^shellcheck\s+disable\b/ },
  { tool: "rubocop", pattern: /^rubocop:\s*disable\b/ },
  { tool: "trivy", pattern: /^trivy:ignore\b/ },
  { tool: "tfsec", pattern: /^tfsec:ignore\b/ },
  { tool: "checkov", pattern: /^checkov:skip\b/ },
  { tool: "hadolint", pattern: /^hadolint\s+ignore\b/ },
  { tool: "gitleaks", pattern: /^gitleaks:allow\b/ },
  { tool: "trufflehog", pattern: /^trufflehog:ignore\b/ },
  { tool: "kit", pattern: /^kit-ignore\s+\S+:/ },
  { tool: "kit self-audit", pattern: /^kit-self-audit:\s*(?:allow-[\w-]+|operator-run)\b/ },
];

/** Prose and data formats: a marker there documents a scanner, it cannot switch one off. */
const SKIPPED_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".markdown",
  ".txt",
  ".rst",
  ".adoc",
  ".json",
  ".lock",
  ".map",
  ".svg",
]);
const MAX_BYTES = 2 * 1024 * 1024;

/** Delimiters of a string that may run past the end of its line. */
const MULTILINE_QUOTES = ["```", '"""', "'''", "`"] as const;
type Carry = { kind: "code"; quote?: string } | { kind: "block" };

/** The marker that starts this comment text, if any. */
function startsWithMarker(text: string): boolean {
  const body = text.replace(/^[\s*!]+/, "");
  return SUPPRESSION_MARKERS.some((marker) => marker.pattern.test(body));
}

/** Length of the comment opener at `i`, or 0. */
function openerAt(line: string, i: number): number {
  const before = i === 0 ? " " : line[i - 1]!;
  const spaced = /\s/.test(before);
  if (line.startsWith("<!--", i)) return 4;
  // `packages/*/` and `dist/**/*` are globs, not block comments.
  if (line.startsWith("/*", i) && !/[\w./*-]/.test(before)) return 2;
  if (line.startsWith("//", i) && before !== ":") return 2;
  if (line[i] === "#" && spaced) return 1;
  if (line.startsWith("-- ", i) && spaced) return 2;
  return 0;
}

function quoteAt(line: string, i: number): string | undefined {
  for (const quote of MULTILINE_QUOTES) if (line.startsWith(quote, i)) return quote;
  return line[i] === '"' || line[i] === "'" ? line[i] : undefined;
}

/** Markers in a comment that starts with one: `# noqa: E501  # type: ignore` holds two. */
function chainedMarkers(comment: string): number {
  if (!startsWithMarker(comment)) return 0;
  let count = 1;
  const chained = /\s(?:#|\/\/)/g;
  for (let match = chained.exec(comment); match; match = chained.exec(comment)) {
    const rest = comment.slice(match.index + match[0].length);
    if (startsWithMarker(rest)) count++;
  }
  return count;
}

/** Scan one line of code from `start`; returns the markers on it and the state for the next line. */
function scanCode(line: string, start: number, quote?: string): { count: number; carry: Carry } {
  let open = quote;
  for (let i = start; i < line.length;) {
    if (open) {
      if (line[i] === "\\") {
        i += 2;
      } else if (line.startsWith(open, i)) {
        i += open.length;
        open = undefined;
      } else {
        i++;
      }
      continue;
    }
    const opener = openerAt(line, i);
    if (opener) {
      const comment = line.slice(i + opener);
      const block = line.startsWith("/*", i) && !comment.includes("*/");
      return {
        count: chainedMarkers(comment),
        carry: block ? { kind: "block" } : { kind: "code" },
      };
    }
    open = quoteAt(line, i);
    i += open?.length ?? 1;
  }
  const carried = open && (MULTILINE_QUOTES as readonly string[]).includes(open) ? open : undefined;
  return { count: 0, carry: { kind: "code", quote: carried } };
}

function scanLine(line: string, carry: Carry): { count: number; carry: Carry } {
  if (carry.kind === "code") {
    // A `*` line outside any string continues a block comment whose opener we did not see.
    if (!carry.quote && /^\s*\*(?!\/)/.test(line)) {
      return { count: startsWithMarker(line) ? 1 : 0, carry };
    }
    return scanCode(line, 0, carry.quote);
  }
  const close = line.indexOf("*/");
  const own = startsWithMarker(line) ? 1 : 0;
  if (close < 0) return { count: own, carry };
  const rest = scanCode(line, close + 2);
  return { count: own + rest.count, carry: rest.carry };
}

/** Number of suppression comments in one file's text. Pure. */
export function countSuppressions(text: string): number {
  let carry: Carry = { kind: "code" };
  let count = 0;
  for (const line of text.split(/\r?\n/)) {
    const result = scanLine(line, carry);
    count += result.count;
    carry = result.carry;
  }
  return count;
}

export interface SuppressionFinding {
  file: string;
  count: number;
}

export interface SuppressionScan {
  findings: SuppressionFinding[];
  didNotRun: boolean;
  issue?: string;
}

function readText(path: string): string | undefined {
  const entry = lstatSync(path, { throwIfNoEntry: false });
  // A link is counted where its target lives; a gitlink or deleted path has nothing to read.
  if (!entry?.isFile() || entry.size > MAX_BYTES) return undefined;
  const bytes = readFileSync(path);
  if (bytes.subarray(0, 8192).includes(0)) return undefined;
  return bytes.toString("utf8");
}

/** Files with at least one suppression comment, keyed by `/`-separated project path. */
export async function scanSuppressions(cwd: string): Promise<SuppressionScan> {
  let inventory;
  try {
    inventory = await listProjectFiles(cwd);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return {
      findings: [],
      didNotRun: true,
      issue: `${reason}. Suppression comments remain uncounted.`,
    };
  }
  const findings: SuppressionFinding[] = [];
  for (const path of inventory.paths) {
    if (SKIPPED_EXTENSIONS.has(extname(path).toLowerCase())) continue;
    const text = readText(join(inventory.root, path));
    const count = text === undefined ? 0 : countSuppressions(text);
    if (count > 0) findings.push({ file: path.split(/[\\/]/).join("/"), count });
  }
  return { findings, didNotRun: false };
}
