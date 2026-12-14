/**
 * Detect linter and typechecker configuration weakening since HEAD (or a base git ref).
 *
 * Agents sometimes silence lint/type failures by turning rules off, lowering TypeScript strictness,
 * adding paths to ignore lists, or raising complexity/line thresholds in config files instead of
 * fixing the code. Pure diff analysis (ADR-0001): deterministic, zero-LLM.
 */
import { posix } from "node:path";
import type { StandardsCheckResult } from "./check-standards.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export interface LinterWeakeningHit {
  file: string;
  reason: string;
  line: string;
}

const EXACT_CONFIG_NAMES = new Set([
  ".eslintrc",
  ".eslintrc.json",
  ".eslintrc.js",
  ".eslintrc.cjs",
  ".eslintrc.yml",
  ".eslintrc.yaml",
  ".oxlintrc.json",
  ".oxlintrc.jsonc",
  "oxlint.json",
  "biome.json",
  "biome.jsonc",
  "tsconfig.json",
  "ruff.toml",
  ".ruff.toml",
  "pyproject.toml",
  "clippy.toml",
  ".clippy.toml",
  ".golangci.yml",
  ".golangci.yaml",
]);

const CONFIG_PATTERNS = [/^eslint\.config\.(?:js|mjs|cjs|ts|mts|cts)$/, /^tsconfig\.[^/]+\.json$/];

/** True when a repo-relative path names a recognized linter or typechecker config file. */
export function isLinterConfigPath(relPath: string): boolean {
  const base = posix.basename(relPath.replaceAll("\\", "/"));
  return EXACT_CONFIG_NAMES.has(base) || CONFIG_PATTERNS.some((re) => re.test(base));
}

const RULE_OFF_RE =
  /(?:["'][@a-z0-9/_-]+["']|[a-z0-9_-]+)\s*[:=]\s*(?:["']off["']|0\b|\[\s*(?:["']off["']|0\b))/i;
const TS_STRICT_OFF_RE =
  /"(?:strict|noImplicitAny|strictNullChecks|noUnusedLocals|noUnusedParameters|noUncheckedIndexedAccess)"\s*:\s*false\b/;
const TS_STRICT_ON_RE =
  /"(?:strict|noImplicitAny|strictNullChecks|noUnusedLocals|noUnusedParameters|noUncheckedIndexedAccess)"\s*:\s*true\b/;
const IGNORE_LIST_RE =
  /(?:["']?(?:ignores?|extend-ignore|per-file-ignores|exclude|disable|disabled|skip_files)["']?\s*[:=])/i;
const THRESHOLD_RE =
  /(?:["']?(?:max-complexity|max-lines(?:-per-function)?|max-depth|max-statements|complexity|line-length)["']?\s*[:=]\s*(?:\[\s*["'](?:warn|error)["']\s*,\s*)?)(\d+)/i;

function classifyAddedLine(
  file: string,
  added: string,
  removedThresholds: ReadonlyMap<string, number>,
): LinterWeakeningHit | null {
  const trimmed = added.trim();
  if (!trimmed || trimmed.startsWith("//") || trimmed.startsWith("#") || trimmed.startsWith("*")) {
    return null;
  }
  if (TS_STRICT_OFF_RE.test(trimmed)) {
    return { file, reason: "TypeScript strictness flag set to false", line: trimmed };
  }
  if (RULE_OFF_RE.test(trimmed)) {
    return { file, reason: "linter rule set to off/0", line: trimmed };
  }
  if (IGNORE_LIST_RE.test(trimmed)) {
    return { file, reason: "linter ignore/exclude/disable list modified", line: trimmed };
  }
  const tm = THRESHOLD_RE.exec(trimmed);
  if (tm) {
    const key = tm[0]
      .slice(0, tm[0].length - tm[1].length)
      .toLowerCase()
      .replace(/\s+/g, "");
    const nextVal = Number(tm[1]);
    const prevVal = removedThresholds.get(key);
    if (prevVal !== undefined && nextVal > prevVal) {
      return {
        file,
        reason: `linter threshold relaxed (${prevVal} -> ${nextVal})`,
        line: trimmed,
      };
    }
  }
  return null;
}

function recordRemovedContext(
  removed: string,
  removedThresholds: Map<string, number>,
  removedStrictFlags: Set<string>,
): void {
  const trimmed = removed.trim();
  const tm = THRESHOLD_RE.exec(trimmed);
  if (tm) {
    const key = tm[0]
      .slice(0, tm[0].length - tm[1].length)
      .toLowerCase()
      .replace(/\s+/g, "");
    removedThresholds.set(key, Number(tm[1]));
  }
  const sm = TS_STRICT_ON_RE.exec(trimmed);
  if (sm) removedStrictFlags.add(sm[0]);
}

function parseDiffHeader(line: string): string | null {
  const m = /^diff --git a\/(.+?) b\/(.+)$/.exec(line);
  return m ? m[2] : null;
}

function flushHunkFindings(
  file: string | null,
  addedLines: readonly string[],
  removedThresholds: ReadonlyMap<string, number>,
  removedStrictFlags: ReadonlySet<string>,
  hits: LinterWeakeningHit[],
): void {
  if (!file || !isLinterConfigPath(file)) return;
  for (const line of addedLines) {
    const hit = classifyAddedLine(file, line, removedThresholds);
    if (hit) hits.push(hit);
  }
  const hasStrictFalse = addedLines.some((l) => TS_STRICT_OFF_RE.test(l));
  for (const flag of removedStrictFlags) {
    if (!hasStrictFalse && !addedLines.some((l) => l.includes(flag))) {
      hits.push({ file, reason: "TypeScript strictness flag removed", line: flag });
    }
  }
}

/** Pure diff scanner: returns weakening hits across recognized linter/typechecker config files. */
export function detectLinterWeakeningFromDiff(diffText: string): LinterWeakeningHit[] {
  const hits: LinterWeakeningHit[] = [];
  let currentFile: string | null = null;
  let removedThresholds = new Map<string, number>();
  let removedStrictFlags = new Set<string>();
  let addedLines: string[] = [];

  const reset = (): void => {
    flushHunkFindings(currentFile, addedLines, removedThresholds, removedStrictFlags, hits);
    removedThresholds = new Map();
    removedStrictFlags = new Set();
    addedLines = [];
  };

  for (const raw of diffText.split(/\r?\n/)) {
    const header = parseDiffHeader(raw);
    if (header !== null) {
      reset();
      currentFile = header;
    } else if (raw.startsWith("@@ ")) {
      reset();
    } else if (!raw.startsWith("---") && !raw.startsWith("+++")) {
      if (raw.startsWith("-"))
        recordRemovedContext(raw.slice(1), removedThresholds, removedStrictFlags);
      else if (raw.startsWith("+")) addedLines.push(raw.slice(1));
    }
  }
  reset();
  return hits;
}

export interface LinterWeakeningCheckOptions {
  cwd: string;
  enforce?: boolean;
  baseRef?: string;
  /** Injected diff for deterministic tests. */
  diffText?: string;
}

/** Check whether linter/typechecker configs were weakened compared to `baseRef` (default `HEAD`). */
export async function checkLinterConfigWeakening(
  opts: LinterWeakeningCheckOptions,
): Promise<StandardsCheckResult> {
  const name = "linter config weakening";
  let diff = opts.diffText;
  if (diff === undefined) {
    const base = opts.baseRef ?? "HEAD";
    const res = await execFileNoThrow(
      "git",
      ["-c", "core.fsmonitor=false", "diff", "--no-ext-diff", "--unified=0", base, "--"],
      { cwd: opts.cwd, timeout: 10_000 },
    );
    if (!res.ok) {
      return {
        category: "standards",
        dimension: "general",
        name,
        status: "skip",
        detail: "git diff unavailable (not a git repo or no HEAD commit)",
      };
    }
    diff = res.stdout;
  }
  const hits = detectLinterWeakeningFromDiff(diff);
  if (hits.length === 0) {
    return {
      category: "standards",
      dimension: "general",
      name,
      status: "pass",
      detail: "no linter/typechecker config weakening since HEAD",
    };
  }
  const enforce = opts.enforce ?? false;
  return {
    category: "standards",
    dimension: "general",
    name,
    status: enforce ? "fail" : "warn",
    severity: enforce ? "high" : "medium",
    detail: `${hits.length} linter/typechecker config weakening change(s) since HEAD`,
    files: hits.slice(0, 10).map((h) => `${h.file}: ${h.reason} (${h.line.slice(0, 80)})`),
  };
}
