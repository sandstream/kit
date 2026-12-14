/**
 * Test-coverage enforcement.
 *
 * Walks src/ and reports source files without a sibling `.test.ts` (or
 * `.test.js`). When the root has no src/, it walks each workspace's src/,
 * app/ and components/ dirs (package.json `workspaces` / pnpm-workspace.yaml).
 * The source dirs are not configurable. One `.kit.toml` key adds a row:
 * `[tests] require_smoke = true` makes `kit check` / `kit review` look for a spec
 * tagged `@smoke` under `e2e/`, `tests/e2e/` or `smoke/` (`smoke test present`);
 * unset, that row does not appear. `--enforce-tests` turns warnings into failures.
 *
 * Net-new vs baseline: existing untested files can be frozen via
 * `.kit-baseline.json` (see baseline.ts) — only new gaps then fail.
 */

import { readFile, access } from "node:fs/promises";
import { resolve, relative, basename, join } from "node:path";
import { walkSourceFiles } from "./source-walk.js";
import { workspaceSourceDirs } from "./workspaces.js";

export interface TestCheckResult {
  category: "tests";
  name: string;
  status: "pass" | "fail" | "warn" | "skip";
  detail: string;
  files?: string[];
  severity?: "high" | "medium" | "low";
}

const DEFAULT_SRC_DIRS = ["src"];
const DEFAULT_EXCLUDE_SUFFIXES = [
  ".test.ts",
  ".test.js",
  ".test-support.ts",
  ".test-support.js",
  ".spec.ts",
  ".spec.js",
  ".d.ts",
];
const DEFAULT_EXCLUDE_NAMES = ["index.ts", "index.js", "types.ts"];

async function pathExists(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

/**
 * Source files under `root` that should carry a sibling test, applying this
 * check's own exclusions (.test/.spec/.d.ts suffixes + index/types names) on
 * top of the shared walker. We pass includeTests so the shared walker doesn't
 * drop `.test.ts` itself — the suffix filter below handles all exclusions, so
 * behavior is identical to the previous bespoke walker.
 */
function collectSourceFiles(root: string): string[] {
  return walkSourceFiles(root, {
    exts: [".ts", ".js"],
    includeTests: true,
    skipDirs: ["node_modules"],
  }).filter((full) => {
    const name = basename(full);
    if (DEFAULT_EXCLUDE_SUFFIXES.some((s) => name.endsWith(s))) return false;
    if (DEFAULT_EXCLUDE_NAMES.includes(name)) return false;
    return true;
  });
}

function siblingTestPath(srcPath: string): string {
  return srcPath.replace(/\.(ts|js)$/, ".test.$1");
}

/** What a walk of the source dirs found: the files counted as source, and those without a test. */
interface SourceInventory {
  /** Source files counted, after the exclusions above. */
  counted: number;
  /** .ts/.js files the exclusions dropped (index, types, tests, specs, declarations). */
  excluded: string[];
  /** Counted files with no sibling test, relative to cwd and sorted. */
  untested: string[];
}

async function inventorySources(cwd: string, srcDirs: string[]): Promise<SourceInventory> {
  const inv: SourceInventory = { counted: 0, excluded: [], untested: [] };
  for (const dir of srcDirs) {
    const root = resolve(cwd, dir);
    if (!(await pathExists(root))) continue;
    const files = collectSourceFiles(root);
    inv.counted += files.length;
    const all = walkSourceFiles(root, {
      exts: [".ts", ".js"],
      includeTests: true,
      skipDirs: ["node_modules"],
    });
    const kept = new Set(files);
    inv.excluded.push(...all.filter((f) => !kept.has(f)).map((f) => relative(cwd, f)));
    for (const file of files) {
      if (!(await pathExists(siblingTestPath(file)))) inv.untested.push(relative(cwd, file));
    }
  }
  inv.untested.sort();
  inv.excluded.sort();
  return inv;
}

/**
 * Find source files without a sibling test file.
 * Returns relative paths so the result is stable across machines.
 */
export async function findUntestedSources(
  cwd = process.cwd(),
  srcDirs: string[] = DEFAULT_SRC_DIRS,
): Promise<string[]> {
  return (await inventorySources(cwd, srcDirs)).untested;
}

const SMOKE_DIRS = ["e2e", join("tests", "e2e"), "smoke"];
const SMOKE_EXTS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];

/**
 * Look for at least one spec tagged `@smoke` (a Playwright title or `tag`). Spec and test files
 * are what this looks for, so it walks them all: `collectSourceFiles` drops `.spec.ts` and
 * `.test.ts`, which made `e2e/home.spec.ts` invisible to this check.
 */
async function hasSmokeTests(
  cwd = process.cwd(),
  smokeDirs: string[] = SMOKE_DIRS,
): Promise<boolean> {
  for (const dir of smokeDirs) {
    const root = resolve(cwd, dir);
    if (!(await pathExists(root))) continue;
    const files = walkSourceFiles(root, {
      exts: SMOKE_EXTS,
      includeTests: true,
      skipDirs: ["node_modules"],
    });
    for (const file of files) {
      try {
        const content = await readFile(file, "utf-8");
        if (/@smoke\b/.test(content)) return true;
      } catch {
        continue;
      }
    }
  }
  return false;
}

const ROW = { category: "tests", name: "unit-test coverage" } as const;

/**
 * The coverage row. Zero files counted is not "every source file has a test": that sentence would
 * be vacuously true of an empty walk (measured: a `src/` holding only `index.js`, which is excluded
 * by default, passed). It is an honest skip that says what the walk found.
 */
function coverageRow(
  inv: SourceInventory,
  srcDirs: string[],
  baselineList: string[] | undefined,
  enforce: boolean,
): TestCheckResult {
  if (inv.counted === 0) {
    const where = srcDirs.join(", ");
    const found = inv.excluded.length
      ? `${inv.excluded.length} .ts/.js file(s) in ${where}, all excluded by name or suffix (${inv.excluded.slice(0, 3).join(", ")}${inv.excluded.length > 3 ? ", …" : ""})`
      : `no .ts/.js files in ${where}`;
    return {
      ...ROW,
      status: "skip",
      detail: `no source files counted: ${found}`,
    };
  }
  const { untested } = inv;
  const baseline = new Set(baselineList ?? []);
  const netNew = untested.filter((f) => !baseline.has(f));
  if (untested.length === 0) {
    return {
      ...ROW,
      status: "pass",
      detail: `every source file has a sibling .test file (${inv.counted} counted)`,
    };
  }
  if (netNew.length === 0) {
    return {
      ...ROW,
      status: "warn",
      detail: `${untested.length} pre-existing untested file(s) (baseline-frozen)`,
      severity: "low",
    };
  }
  return {
    ...ROW,
    status: enforce ? "fail" : "warn",
    detail: `${netNew.length} new untested file(s) (${untested.length} total)`,
    severity: enforce ? "high" : "medium",
    files: netNew.slice(0, 10),
  };
}

/**
 * Top-level test-enforcement check.
 * Loads baseline (if present) and only counts net-new untested files
 * against the gate.
 */
export async function checkTests(
  opts: {
    cwd?: string;
    enforce?: boolean;
    requireSmoke?: boolean;
    srcDirs?: string[];
    baseline?: string[];
  } = {},
): Promise<TestCheckResult[]> {
  const cwd = opts.cwd ?? process.cwd();
  const enforce = opts.enforce ?? false;
  const results: TestCheckResult[] = [];

  // Monorepo (#249): when the root has no src dirs, resolve workspaces
  // (package.json workspaces / pnpm-workspace.yaml) and scan each workspace's
  // source dirs instead of returning an empty green for a tree full of code.
  let srcDirs = opts.srcDirs ?? DEFAULT_SRC_DIRS;
  const anyRootDir = (await Promise.all(srcDirs.map((d) => pathExists(resolve(cwd, d))))).some(
    Boolean,
  );
  if (!anyRootDir && !opts.srcDirs) {
    const wsDirs = workspaceSourceDirs(cwd);
    if (wsDirs.length > 0) srcDirs = wsDirs;
  }

  // No sources at all = N/A — but say so in monorepo terms so an empty scan is
  // never mistaken for a clean one.
  const anyDirExists = (await Promise.all(srcDirs.map((d) => pathExists(resolve(cwd, d))))).some(
    Boolean,
  );
  if (!anyDirExists) {
    results.push({
      category: "tests",
      name: "unit-test coverage",
      status: "skip",
      detail:
        "no source directories matched (src/ or workspace src dirs) — if this is a monorepo, declare the packages in package.json `workspaces` or pnpm-workspace.yaml; the source dirs are not configurable",
    });
    return results;
  }

  results.push(coverageRow(await inventorySources(cwd, srcDirs), srcDirs, opts.baseline, enforce));

  if (opts.requireSmoke) {
    const hasSmoke = await hasSmokeTests(cwd);
    results.push({
      category: "tests",
      name: "smoke test present",
      status: hasSmoke ? "pass" : enforce ? "fail" : "warn",
      detail: hasSmoke
        ? "at least one @smoke-tagged spec found"
        : "no @smoke-tagged spec under e2e/, tests/e2e/ or smoke/ ([tests] require_smoke = true asks for one)",
      severity: hasSmoke ? undefined : enforce ? "high" : "medium",
    });
  }

  return results;
}
