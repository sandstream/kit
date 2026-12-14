/**
 * `kit scope`'s ratchet on the checks themselves: settings this branch loosened relative to its base.
 *
 * An agent can answer a red check by adding code (what `kit scope`'s growth measures) or by switching
 * the check off. This reads the settings that decide what counts as a finding, at the merge-base and
 * at the head, and lists each one that got looser (kit-research `review-loop-scope-creep-vs-kit`,
 * follow-up 2026-12-14, Innovation):
 *
 *   type checking  `tsconfig.json` (`strict`, `noImplicitAny`, `strictNullChecks`, through `extends`),
 *                  mypy (`strict`, `disallow_untyped_defs`), pyright (`typeCheckingMode`), read with
 *                  src/type-strictness.ts: the root files and every changed file of those names;
 *   `.kit.toml`    a `[standards.general]` limit raised or removed (against kit's default), a `[review]`
 *                  limit raised or removed, a `[review]` `flag_*` switch or `[standards] enforce`
 *                  turned off or removed.
 *
 * Report only, like the other signals; `[review] flag_loosened = true` makes it fail the run
 * (src/config-review.ts). Text over config files through `git show`, no model (ADR-0001); whether
 * the loosening is wanted is the person's call (ADR-0007).
 */
import { posix } from "node:path";
import { parse as parseToml } from "smol-toml";

import { DEFAULT_STANDARDS_THRESHOLDS } from "./check-standards.js";
import {
  mypyStrictness,
  pyrightStrictness,
  tsStrictness,
  type ReadRepoFile,
  type Strictness,
} from "./type-strictness.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

export interface LoosenedSetting {
  file: string;
  setting: string;
  before: string;
  after: string;
}

export const LOOSENED_NOTE =
  "loosened settings: root and changed tsconfig*.json, mypy and pyright config, and .kit.toml limits; an eslint rule's severity or a threshold on a CI command line is not read";

const KIT_FILE = ".kit.toml";
const TS_CONFIG = /^tsconfig(?:\.[^/]*)?\.json$/;
const PY_CONFIGS = new Set([
  "pyproject.toml",
  "mypy.ini",
  ".mypy.ini",
  "setup.cfg",
  "pyrightconfig.json",
]);

/** Higher is looser. A removed `[standards.general]` limit falls back to kit's default. */
const GENERAL_LIMITS: Record<string, number> = {
  max_complexity: DEFAULT_STANDARDS_THRESHOLDS.maxComplexity,
  max_function_lines: DEFAULT_STANDARDS_THRESHOLDS.maxFunctionLines,
  max_file_lines: DEFAULT_STANDARDS_THRESHOLDS.maxFileLines,
  max_duplication_pct: DEFAULT_STANDARDS_THRESHOLDS.maxDuplicationPct,
};
/** Higher is looser; removed means no limit at all. */
const REVIEW_LIMITS = ["max_growth", "max_new_files", "max_test_share", "max_behind"];
/** true is stricter; false or removed is looser. */
const SWITCHES: [string, string][] = [
  ["standards", "enforce"],
  ["review", "flag_faked_calls"],
  ["review", "flag_test_oracle"],
  ["review", "flag_loosened"],
];

const table = (v: unknown): Record<string, unknown> =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};

function parseKit(text: string | undefined): Record<string, unknown> | null {
  if (text === undefined) return {};
  try {
    return parseToml(text) as Record<string, unknown>;
  } catch {
    return null;
  }
}

const num = (v: unknown): number | undefined => (typeof v === "number" ? v : undefined);
const shown = (v: number | undefined, fallback: string) => (v === undefined ? fallback : String(v));

function looserLimits(before: Record<string, unknown>, after: Record<string, unknown>) {
  const out: LoosenedSetting[] = [];
  const gb = table(table(before.standards).general);
  const ga = table(table(after.standards).general);
  for (const [key, def] of Object.entries(GENERAL_LIMITS)) {
    const b = num(gb[key]);
    const a = num(ga[key]);
    if ((a ?? def) > (b ?? def)) {
      const was = shown(b, `${def} (default)`);
      const now = shown(a, `removed, ${def} (default)`);
      out.push({ file: KIT_FILE, setting: `standards.general.${key}`, before: was, after: now });
    }
  }
  const rb = table(before.review);
  const ra = table(after.review);
  for (const key of REVIEW_LIMITS) {
    const b = num(rb[key]);
    const a = num(ra[key]);
    if (b !== undefined && (a === undefined || a > b)) {
      const now = shown(a, "removed");
      out.push({ file: KIT_FILE, setting: `review.${key}`, before: String(b), after: now });
    }
  }
  return out;
}

function switchesOff(before: Record<string, unknown>, after: Record<string, unknown>) {
  const out: LoosenedSetting[] = [];
  for (const [section, key] of SWITCHES) {
    const a = table(after[section])[key];
    if (table(before[section])[key] === true && a !== true) {
      const now = a === undefined ? "removed" : String(a);
      out.push({ file: KIT_FILE, setting: `${section}.${key}`, before: "true", after: now });
    }
  }
  return out;
}

/** The `.kit.toml` settings that got looser; nothing when either side does not parse. */
export function loosenedKitSettings(
  before: string | undefined,
  after: string | undefined,
): LoosenedSetting[] {
  const b = parseKit(before);
  const a = parseKit(after);
  if (!b || !a) return [];
  return [...looserLimits(b, a), ...switchesOff(b, a)];
}

/** Each setting on at `before` and off at `after`; a verdict kit could not reach is not compared. */
export function loosenedStrictness(
  before: Strictness | null,
  after: Strictness | null,
): LoosenedSetting[] {
  if (!before || after?.unknown) return [];
  const out: LoosenedSetting[] = [];
  for (const [setting, on] of Object.entries(before.flags)) {
    if (!on || after?.flags[setting]) continue;
    const gap = after?.gaps.find((g) => g.setting === setting);
    const now = !after ? "removed" : (gap?.value ?? "false");
    const was = setting === "typeCheckingMode" ? "strict" : "true";
    out.push({ file: after?.file ?? before.file, setting, before: was, after: now });
  }
  return out;
}

/**
 * Run a synchronous reader against files fetched on demand: each pass records the paths it missed,
 * fetches them, and runs again, until a pass misses nothing (an `extends` chain needs one per level).
 */
async function withFetched<T>(
  fetch: (rel: string) => Promise<string | undefined>,
  cache: Map<string, string | undefined>,
  fn: (read: ReadRepoFile) => T,
): Promise<T> {
  for (let pass = 0; pass < 6; pass++) {
    const missing = new Set<string>();
    const result = fn((rel) => {
      if (!cache.has(rel)) missing.add(rel);
      return cache.get(rel);
    });
    if (missing.size === 0) return result;
    for (const rel of missing) cache.set(rel, await fetch(rel));
  }
  return fn((rel) => cache.get(rel));
}

function showAt(cwd: string, rev: string) {
  return async (rel: string): Promise<string | undefined> => {
    const r = await execFileNoThrow("git", ["show", `${rev}:${rel}`], { cwd, timeout: 10_000 });
    return r.ok ? r.stdout : undefined;
  };
}

type Reader = (read: ReadRepoFile) => Strictness | null;

/** The readers to compare: the root files, and every changed config file of a name they read. */
function readersFor(changed: string[]): Reader[] {
  const tsFiles = new Set(["tsconfig.json"]);
  const pyDirs = new Set([""]);
  for (const path of changed) {
    const name = posix.basename(path);
    if (TS_CONFIG.test(name)) tsFiles.add(path);
    if (PY_CONFIGS.has(name)) pyDirs.add(posix.dirname(path) === "." ? "" : posix.dirname(path));
  }
  const readers: Reader[] = [...tsFiles].map((file) => (read) => tsStrictness(read, file));
  for (const dir of pyDirs) {
    readers.push((read) => mypyStrictness(read, dir));
    readers.push((read) => pyrightStrictness(read, dir));
  }
  return readers;
}

/** Every check setting the branch loosened between `base` and `head`. */
export async function loosenedSettings(
  cwd: string,
  base: string,
  head: string,
): Promise<LoosenedSetting[]> {
  const diff = await execFileNoThrow(
    "git",
    ["diff", "--name-only", "-z", "--no-renames", base, head, "--"],
    { cwd, timeout: 30_000 },
  );
  const changed = diff.ok ? diff.stdout.split("\0").filter(Boolean) : [];
  const fetchBase = showAt(cwd, base);
  const fetchHead = showAt(cwd, head);
  const atBase = new Map<string, string | undefined>();
  const atHead = new Map<string, string | undefined>();
  const out: LoosenedSetting[] = [];
  for (const reader of readersFor(changed)) {
    const before = await withFetched(fetchBase, atBase, reader);
    const after = await withFetched(fetchHead, atHead, reader);
    out.push(...loosenedStrictness(before, after));
  }
  if (changed.includes(KIT_FILE)) {
    out.push(...loosenedKitSettings(await fetchBase(KIT_FILE), await fetchHead(KIT_FILE)));
  }
  const seen = new Set<string>();
  return out.filter((l) => {
    const key = `${l.file}|${l.setting}`;
    return seen.has(key) ? false : (seen.add(key), true);
  });
}
