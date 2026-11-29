/**
 * Generic baseline file for any kit check category.
 *
 * Pattern (copied from `.checkov.yaml`): freeze the set of currently
 * acceptable warnings so future runs only fail on NET-NEW findings.
 *
 * One file (`.kit-baseline.json`) keyed by check category. Stale
 * entries auto-prune on `kit baseline freeze` so the file shrinks
 * as the codebase improves.
 *
 *   {
 *     "version": 1,
 *     "generated": "2026-05-30T09:50:00Z",
 *     "categories": {
 *       "tests": { "untested_files": ["src/legacy.ts", ...] },
 *       "design": { "a11y_violations": ["btn-name", "color-contrast"] }
 *     }
 *   }
 */

import { lstatSync } from "node:fs";
import { mkdtemp, rename, rm, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";
import { parseJsonObject } from "./utils/json-object.js";

export const BASELINE_FILE = ".kit-baseline.json";
const MAX_BASELINE_BYTES = 8 * 1024 * 1024;
const EMPTY_GENERATED = new Date(0).toISOString();

export interface Baseline {
  version: 1;
  generated: string;
  categories: Record<string, Record<string, string[]>>;
}

export interface BaselineIssue {
  status: "malformed" | "unsupported" | "unavailable";
  detail: string;
}

class BaselineReadError extends Error {
  constructor(
    readonly status: BaselineIssue["status"],
    detail: string,
  ) {
    super(detail);
  }
}

function emptyBaseline(): Baseline {
  return { version: 1, generated: EMPTY_GENERATED, categories: {} };
}

function dictionary(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function validCategories(value: Record<string, unknown>): value is Baseline["categories"] {
  return Object.values(value).every(
    (section) =>
      dictionary(section) &&
      Object.values(section).every(
        (entries) => Array.isArray(entries) && entries.every((entry) => typeof entry === "string"),
      ),
  );
}

function parseBaseline(bytes: Buffer): Baseline {
  const parsed = parseJsonObject(bytes, MAX_BASELINE_BYTES);
  if ("issues" in parsed) {
    const [issue] = parsed.issues;
    const status = issue?.code === "input-limit" ? "unsupported" : "malformed";
    throw new BaselineReadError(status, issue?.message ?? "baseline has invalid JSON");
  }
  const { value } = parsed;
  const { version, categories, generated } = value;
  if (typeof version !== "number" || !Number.isSafeInteger(version))
    throw new BaselineReadError("malformed", "baseline missing integer 'version'");
  if (version !== 1)
    throw new BaselineReadError("unsupported", `unsupported baseline version: ${version}`);
  if (!dictionary(categories))
    throw new BaselineReadError("malformed", "baseline missing 'categories' object");
  if (!validCategories(categories))
    throw new BaselineReadError("malformed", "baseline categories must contain lists of strings");
  return {
    ...value,
    version,
    categories,
    generated: typeof generated === "string" ? generated : EMPTY_GENERATED,
  };
}

function readBaseline(cwd: string): Baseline {
  const path = resolve(cwd, BASELINE_FILE);
  const entry = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (entry === undefined) return emptyBaseline();
  if (!entry.isFile()) throw new BaselineReadError("unsupported", "baseline is not a regular file");
  if (entry.size > BigInt(MAX_BASELINE_BYTES))
    throw new BaselineReadError("unsupported", "baseline exceeds its supported size limit");
  const bytes = readRegularFileBytesIfPresent(path, MAX_BASELINE_BYTES, entry);
  if (bytes === null)
    throw new BaselineReadError("unavailable", "baseline changed during the read");
  return parseBaseline(bytes);
}

export async function loadBaseline(cwd = process.cwd()): Promise<Baseline> {
  const { baseline, issue } = await loadBaselineForGate(cwd);
  if (issue) throw new Error(`failed to read ${BASELINE_FILE}: ${issue.detail}`);
  return baseline;
}

/** An unreadable or damaged baseline cannot suppress findings. */
export async function loadBaselineForGate(
  cwd = process.cwd(),
): Promise<{ baseline: Baseline; ignored: string | null; issue?: BaselineIssue }> {
  try {
    return { baseline: readBaseline(cwd), ignored: null };
  } catch (error) {
    const issue: BaselineIssue =
      error instanceof BaselineReadError
        ? { status: error.status, detail: error.message }
        : { status: "unavailable", detail: "baseline file could not be read" };
    return { baseline: emptyBaseline(), ignored: issue.detail, issue };
  }
}

/** Lookup baseline entries for one category + key. Returns empty array if absent. */
export function baselineGet(baseline: Baseline, category: string, key: string): string[] {
  const { categories } = baseline;
  if (!categories || !Object.hasOwn(categories, category)) return [];
  const section = categories[category];
  return section && Object.hasOwn(section, key) ? (section[key] ?? []) : [];
}

/**
 * Replace the entries for one category+key. Mutates `baseline`.
 * Empty array drops the key. Empty category drops the category.
 */
export function baselineSet(
  baseline: Baseline,
  category: string,
  key: string,
  entries: string[],
): void {
  if (entries.length === 0) {
    if (baseline.categories[category]) {
      delete baseline.categories[category][key];
      if (Object.keys(baseline.categories[category]).length === 0) {
        delete baseline.categories[category];
      }
    }
    return;
  }
  baseline.categories[category] ??= {};
  baseline.categories[category][key] = [...entries].sort();
}

export async function saveBaseline(baseline: Baseline, cwd = process.cwd()): Promise<void> {
  const generated = new Date().toISOString();
  const content = JSON.stringify({ ...baseline, generated }, null, 2) + "\n";
  if (Buffer.byteLength(content, "utf8") > MAX_BASELINE_BYTES) {
    throw new Error(`${BASELINE_FILE} exceeds the baseline size limit`);
  }
  const categories = Object.keys(baseline.categories);
  const path = resolve(cwd, BASELINE_FILE);
  const staging = await mkdtemp(join(dirname(path), ".kit-baseline-"));
  const temporary = join(staging, "content");
  try {
    await writeFile(temporary, content, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, path);
    baseline.generated = generated;
    // Every caller is a freeze: record that the floor moved after publication.
    const { auditFloorFreeze } = await import("./floor-audit.js");
    await auditFloorFreeze(categories, cwd);
  } finally {
    await rm(staging, { recursive: true, force: true, maxRetries: 3, retryDelay: 20 });
  }
}
