/**
 * `kit adr` — ADR → gate. Enforce the machine-readable `kit-enforce` block of an
 * accepted Architecture Decision Record, cited back to the ADR.
 *
 *   kit adr list    every ADR + status + enforced / documented-only
 *   kit adr check   run accepted ADRs' rules over the repo (default): forbid_pattern,
 *                   require_pattern, and forbid_import (direct, transitive, cross-package)
 *   kit adr freeze  snapshot current violations/gaps into .kit-baseline.json so only
 *                   NEW ones gate (mirrors `kit standards freeze`)
 *
 * kit never interprets ADR prose (off-charter); it enforces only the explicit
 * toml block. Only `accepted` ADRs gate; an accepted ADR with no rules is surfaced
 * as "documented, not enforced" — never silently green. An accepted ADR whose block does not
 * fully parse (TOML error, unknown kind or key, missing value) fails the gate, never shrinks it.
 *
 * Some decisions are not expressible in the block's grammar (no `paths` negation;
 * patterns match line by line; the manifest is not in the walked file set). Those name
 * their real enforcement point in frontmatter — `enforced_by: [src/x.test.ts]` — which
 * `adr list` prints and `adr check` verifies exists, so the pointer cannot rot into a
 * claim of coverage that is not coverage. A transitive forbid_import
 * that hits an unresolvable relative import is a `gap` (can't prove), not a pass.
 *
 * This file also owns the impure `node_modules` resolver injected into the pure evaluator
 * so `follow_packages = true` can cross npm package boundaries without src/adr.ts doing I/O.
 *
 * `adrCheck` is the embeddable gate reused by `kit review` and the pre-commit hook.
 */
import { readFileSync as read, existsSync as exists, statSync } from "node:fs";
import { relative as rel, join as pathJoin, dirname, isAbsolute } from "node:path";
import { c } from "../utils/colors.js";
import { walkSourceFiles } from "../source-walk.js";
import {
  parseAdr,
  evaluateAdr,
  adrIsEnforced,
  type Adr,
  type AdrViolation,
  type PackageResolver,
} from "../adr.js";
import { baselineSet, type Baseline } from "../baseline.js";
import { parseAreas } from "../areas.js";

const ADR_DIRS = ["docs/adr", "docs/decisions"];
const CODE_EXTS = [".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".rs", ".java", ".rb", ".php"];
const BASELINE_CATEGORY = "adr";
/** Extensions tried when a specifier omits one (`.json` included: a JSON module is a real edge). */
const RESOLVE_EXTS = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json"];

function isFile(p: string): boolean {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
}

/** `<path>`, `<path><ext>`, then `<path>/index<ext>` — Node/TS resolution, narrowed to files. */
function tryFile(base: string): string | null {
  const bases = [base];
  const jsExt = base.match(/\.(js|jsx|mjs|cjs)$/);
  // A `.js` specifier compiled from TS resolves to the `.ts` source (ESM/TS convention).
  if (jsExt) bases.push(base.slice(0, -jsExt[0].length));
  for (const b of bases) {
    for (const ext of RESOLVE_EXTS) if (isFile(b + ext)) return b + ext;
    for (const ext of RESOLVE_EXTS.slice(1)) {
      const idx = pathJoin(b, `index${ext}`);
      if (isFile(idx)) return idx;
    }
  }
  return null;
}

/** Split a bare specifier into package name + subpath. Null for `#imports` (private mappings). */
function splitBare(specifier: string): { name: string; sub: string } | null {
  if (specifier.startsWith("#")) return null;
  const parts = specifier.split("/");
  if (specifier.startsWith("@")) {
    if (parts.length < 2) return null;
    return { name: parts.slice(0, 2).join("/"), sub: parts.slice(2).join("/") };
  }
  return { name: parts[0], sub: parts.slice(1).join("/") };
}

/** Entry-point candidates from a package.json, most specific first. */
function entryCandidates(pkg: Record<string, unknown>): string[] {
  const out: string[] = [];
  const push = (v: unknown): void => {
    if (typeof v === "string") out.push(v);
  };
  const exp = pkg.exports;
  if (typeof exp === "string") push(exp);
  else if (exp && typeof exp === "object") {
    const root = (exp as Record<string, unknown>)["."] ?? exp;
    if (typeof root === "string") push(root);
    else if (root && typeof root === "object") {
      for (const cond of ["import", "module", "require", "node", "default"]) {
        const v = (root as Record<string, unknown>)[cond];
        push(v);
        if (v && typeof v === "object") push((v as Record<string, unknown>).default);
      }
    }
  }
  push(pkg.module);
  push(pkg.main);
  return out;
}

/** Nearest `node_modules/<name>` walking up from `fromDir`, as Node itself resolves. */
function findPackageDir(fromDir: string, name: string): string | null {
  let dir = fromDir;
  for (;;) {
    const cand = pathJoin(dir, "node_modules", name);
    try {
      if (statSync(cand).isDirectory()) return cand;
    } catch {
      /* keep walking up */
    }
    const parent = dirname(dir);
    if (parent === dir) return null;
    dir = parent;
  }
}

/** A package's declared entry point (exports → module → main → index), or null. */
function resolvePackageEntry(pkgDir: string): string | null {
  let manifest: Record<string, unknown>;
  try {
    manifest = JSON.parse(read(pathJoin(pkgDir, "package.json"), "utf-8"));
  } catch {
    return tryFile(pathJoin(pkgDir, "index")); // no/unreadable manifest → CJS default only
  }
  for (const cand of entryCandidates(manifest)) {
    const hit = tryFile(pathJoin(pkgDir, cand));
    if (hit) return hit;
  }
  return tryFile(pathJoin(pkgDir, "index"));
}

/** Resolve a bare specifier as imported from `fromDir`, via the nearest `node_modules`. */
function resolveBare(fromDir: string, specifier: string): string | null {
  const bare = splitBare(specifier);
  if (!bare) return null;
  const pkgDir = findPackageDir(fromDir, bare.name);
  if (!pkgDir) return null;
  return bare.sub ? tryFile(pathJoin(pkgDir, bare.sub)) : resolvePackageEntry(pkgDir);
}

/**
 * The impure half of the ADR gate: the fs-backed resolver that lets a transitive
 * `forbid_import` with `follow_packages = true` cross npm package boundaries. Deliberately
 * conservative — anything it cannot resolve or read returns null, which `evaluateAdr` turns
 * into a `gap` (unproven), never a pass. Keys are absolute paths; results are memoized so a
 * fan-in module is stat'ed once per run.
 */
export function createNodeModulesResolver(cwd: string): PackageResolver {
  const resolveCache = new Map<string, string | null>();
  const readCache = new Map<string, string | null>();
  return {
    resolve(fromFile, specifier) {
      const from = isAbsolute(fromFile) ? fromFile : pathJoin(cwd, fromFile);
      const key = `${from}\u0000${specifier}`;
      const hit = resolveCache.get(key);
      if (hit !== undefined) return hit;
      const out = specifier.startsWith(".")
        ? tryFile(pathJoin(dirname(from), specifier))
        : resolveBare(dirname(from), specifier);
      resolveCache.set(key, out);
      return out;
    },
    read(key) {
      const hit = readCache.get(key);
      if (hit !== undefined) return hit;
      let out: string | null;
      try {
        out = read(key, "utf-8");
      } catch {
        out = null;
      }
      readCache.set(key, out);
      return out;
    },
  };
}

export function loadAdrs(cwd: string): { adr: Adr; file: string }[] {
  const out: { adr: Adr; file: string }[] = [];
  for (const dir of ADR_DIRS) {
    const abs = pathJoin(cwd, dir);
    if (!exists(abs)) continue;
    for (const f of walkSourceFiles(abs, { exts: [".md"] })) {
      const adr = parseAdr(read(f, "utf-8"));
      if (adr) out.push({ adr, file: rel(cwd, f) });
    }
  }
  return out;
}

/**
 * Stable identity of a finding for baselining — deliberately EXCLUDES the line number so an
 * unrelated edit that shifts lines does not silently un-freeze (or re-raise) a known finding.
 */
export function adrFindingKey(v: AdrViolation): string {
  return `${v.adrId}|${v.rule}|${v.file}|${v.detail}`;
}

export interface AdrFindings {
  adrCount: number;
  enforcedCount: number;
  violations: AdrViolation[];
  gaps: AdrViolation[];
  /** Problems in accepted ADRs' `kit-enforce` blocks. Never baselined: a freeze cannot accept them. */
  invalidBlocks: AdrViolation[];
}

/** One finding per problem in an accepted ADR's `kit-enforce` block (none for any other status). */
function invalidBlockFindings(adr: Adr, file: string): AdrViolation[] {
  if (adr.status !== "accepted") return [];
  return adr.enforceErrors.map((error) => ({
    adrId: adr.id,
    file,
    line: error.line,
    rule: "enforce-block" as const,
    detail: error.message,
    message: `${adr.id} kit-enforce block: ${error.message} — not enforced until fixed`,
    kind: "violation" as const,
  }));
}

/**
 * ADR-0014 step 2: in a repository with an area list (`contracts/areas.json`), an accepted ADR
 * names its owner, and each owner is an area key or `person`. Without the list nothing is asked,
 * so a repository that uses `kit adr` without areas keeps passing.
 */
function ownerFindings(cwd: string, adrs: { adr: Adr; file: string }[]): AdrViolation[] {
  const areasFile = pathJoin(cwd, "contracts", "areas.json");
  if (!exists(areasFile)) return [];
  const finding = (adrId: string, file: string, detail: string, message: string): AdrViolation => ({
    adrId,
    file,
    line: 1,
    rule: "require-pattern",
    detail,
    message,
    kind: "violation",
  });
  let keys: Set<string>;
  try {
    keys = new Set(parseAreas(JSON.parse(read(areasFile, "utf-8"))).map((area) => area.key));
  } catch (error) {
    return [
      finding(
        "ADR-0014",
        "contracts/areas.json",
        "areas",
        `contracts/areas.json cannot be read: ${(error as Error).message}`,
      ),
    ];
  }
  keys.add("person");
  return adrs
    .filter(({ adr }) => adr.status === "accepted")
    .flatMap(({ adr, file }) =>
      adr.owner.length === 0
        ? [
            finding(
              adr.id,
              file,
              "owner",
              `${adr.id} is accepted but names no owner: add owner: <area key> or owner: person (ADR-0014)`,
            ),
          ]
        : adr.owner
            .filter((owner) => !keys.has(owner))
            .map((owner) =>
              finding(
                adr.id,
                file,
                owner,
                `${adr.id} names owner ${owner}, which is not an area in contracts/areas.json or person`,
              ),
            ),
    );
}

/** Gather every accepted ADR's findings over the repo. Pure-ish (reads the repo, no gating). */
export function collectAdrFindings(cwd: string): AdrFindings {
  const adrs = loadAdrs(cwd);
  const files = walkSourceFiles(cwd, { exts: CODE_EXTS, includeTests: true }).map((f) => ({
    path: rel(cwd, f).replaceAll("\\", "/"),
    content: read(f, "utf-8"),
  }));
  const violations: AdrViolation[] = ownerFindings(cwd, adrs);
  const gaps: AdrViolation[] = [];
  const invalidBlocks: AdrViolation[] = [];
  let enforcedCount = 0;
  // One resolver per run: its caches are what make a cross-package walk affordable. Rules
  // without `follow_packages` never call it, so this costs nothing when nobody opted in.
  const packages = createNodeModulesResolver(cwd);
  for (const { adr, file } of adrs) {
    // An `enforced_by` pointer is a CLAIM that the decision is enforced somewhere the
    // kit-enforce grammar cannot reach. A pointer at a file that does not exist is worse
    // than no pointer: it reads as coverage. Checked for every accepted ADR, enforced or
    // not — a documented-only ADR may still name an external enforcement point.
    if (adr.status === "accepted") {
      for (const target of adr.enforcedBy) {
        if (!exists(pathJoin(cwd, target))) {
          violations.push({
            adrId: adr.id,
            file,
            line: 1,
            rule: "require-pattern",
            detail: target,
            message: `${adr.id} declares enforced_by: ${target}, which does not exist — an enforcement claim must point at something real`,
            kind: "violation",
          });
        }
      }
    }
    invalidBlocks.push(...invalidBlockFindings(adr, file));
    if (!adrIsEnforced(adr)) continue;
    enforcedCount++;
    for (const v of evaluateAdr(adr, files, { packages, adrFile: file })) {
      (v.kind === "gap" ? gaps : violations).push(v);
    }
  }
  return { adrCount: adrs.length, enforcedCount, violations, gaps, invalidBlocks };
}

/** Snapshot current ADR violations + gaps into the baseline. Returns the number frozen. */
export function freezeAdrBaseline(baseline: Baseline, cwd: string): number {
  const { violations, gaps } = collectAdrFindings(cwd);
  const vKeys = violations.map(adrFindingKey);
  const gKeys = gaps.map(adrFindingKey);
  baselineSet(baseline, BASELINE_CATEGORY, "violations", vKeys);
  baselineSet(baseline, BASELINE_CATEGORY, "gaps", gKeys);
  // The floor: which ADRs were enforced when the baseline was accepted. See floorMoved.
  baselineSet(baseline, BASELINE_CATEGORY, "enforced", enforcedAdrIds(cwd));
  return vKeys.length + gKeys.length;
}

/** Ids of the ADRs enforced now, sorted. */
function enforcedAdrIds(cwd: string): string[] {
  return loadAdrs(cwd)
    .filter(({ adr }) => adrIsEnforced(adr))
    .map(({ adr }) => adr.id)
    .sort();
}

/**
 * An ADR enforced at the last freeze that is not enforced now: demoted (`status` changed),
 * deleted, or its rules removed. Each of those turned a red `adr check` green with no signal
 * (kit-research `retro-skill-self-evolving-agents-vs-kit`). It is a gap until the ADR is restored
 * or a new `kit adr freeze` accepts the lower floor, and that baseline change is the record.
 */
function floorMoved(floor: string[], cwd: string): AdrViolation[] {
  const now = new Set(enforcedAdrIds(cwd));
  return floor
    .filter((id) => !now.has(id))
    .map((id) => ({
      adrId: id,
      file: ADR_DIRS[0]!,
      line: 1,
      rule: "require-pattern" as const,
      detail: "floor moved",
      message: `${id} was enforced at the last \`kit adr freeze\` and is not enforced now (demoted, deleted or its rules removed) — restore it, or re-freeze to accept the lower floor`,
      kind: "gap" as const,
    }));
}

/** Structured result of the ADR gate — what runAdrGate computes and every surface renders. */
export interface AdrGateResult {
  ok: boolean;
  adrCount: number;
  enforcedCount: number;
  /** Net-new (not baseline-frozen) violations / unprovable rules. */
  violations: AdrViolation[];
  gaps: AdrViolation[];
  /** How many findings the baseline suppressed. */
  suppressed: number;
  baselineIgnored: string | null;
}

/**
 * The ADR gate core: loads the baseline (fail-open on a corrupt file — a baseline only
 * ever SUPPRESSES, so an unreadable one gates on everything), suppresses frozen findings,
 * and returns the structured verdict. No printing — adrCheck (CLI) and `kit review`'s
 * ADR stage (collectReview) both consume this, so the surfaces can't diverge.
 */
export async function runAdrGate(cwd = process.cwd()): Promise<AdrGateResult> {
  const adrs = loadAdrs(cwd);
  const { loadBaselineForGate, baselineGet } = await import("../baseline.js");
  const { baseline, ignored } = await loadBaselineForGate(cwd);
  const moved = floorMoved(baselineGet(baseline, BASELINE_CATEGORY, "enforced"), cwd);
  if (adrs.length === 0 && moved.length === 0) {
    return {
      ok: true,
      adrCount: 0,
      enforcedCount: 0,
      violations: [],
      gaps: [],
      suppressed: 0,
      baselineIgnored: null,
    };
  }

  const frozen = new Set([
    ...baselineGet(baseline, BASELINE_CATEGORY, "violations"),
    ...baselineGet(baseline, BASELINE_CATEGORY, "gaps"),
  ]);

  const { enforcedCount, violations, gaps, invalidBlocks } = collectAdrFindings(cwd);
  const liveViolations = [
    ...invalidBlocks,
    ...violations.filter((v) => !frozen.has(adrFindingKey(v))),
  ];
  const liveGaps = [...gaps.filter((v) => !frozen.has(adrFindingKey(v))), ...moved];
  const suppressed =
    violations.length +
    invalidBlocks.length -
    liveViolations.length +
    (gaps.length - liveGaps.length + moved.length);
  // No enforced ADR and no finding ⇒ nothing to gate (documented, not enforced). A finding still
  // gates with no enforced ADR: a moved floor (demoting every ADR must not be the way to a green
  // check), an invalid enforce block (a typo must not be), or an `enforced_by` that is missing.
  const ok = liveViolations.length === 0 && liveGaps.length === 0;
  return {
    ok,
    adrCount: adrs.length,
    enforcedCount,
    violations: liveViolations,
    gaps: liveGaps,
    suppressed,
    baselineIgnored: ignored,
  };
}

/**
 * The embeddable ADR gate, rendered. Prints runAdrGate's verdict and returns ok.
 * Shared by `kit adr check` and the pre-commit hook (`kit review` renders the
 * structured result itself via collectReview).
 */
export async function adrCheck(cwd = process.cwd()): Promise<boolean> {
  const {
    ok,
    adrCount,
    enforcedCount,
    violations: liveViolations,
    gaps: liveGaps,
    suppressed,
    baselineIgnored,
  } = await runAdrGate(cwd);
  if (adrCount === 0 && ok) {
    console.log(
      `${c.dim}No ADRs found in ${ADR_DIRS.join(" or ")}. Add one with a --- frontmatter (id/title/status) and a \`\`\`toml kit-enforce block.${c.reset}`,
    );
    return true;
  }
  if (baselineIgnored) {
    const { BASELINE_FILE } = await import("../baseline.js");
    console.log(
      `${c.yellow}!${c.reset} ${BASELINE_FILE} ignored (${baselineIgnored}) — gating on all findings`,
    );
  }

  for (const v of liveViolations) {
    console.log(
      `${c.red}✗${c.reset} ${v.file}:${v.line}  ${v.message}  ${c.dim}(${v.adrId})${c.reset}`,
    );
  }
  for (const v of liveGaps) {
    console.log(
      `${c.yellow}?${c.reset} ${v.file}:${v.line}  ${v.message}  ${c.dim}(${v.adrId})${c.reset}`,
    );
  }

  if (enforcedCount === 0 && ok) {
    console.log(
      `${c.yellow}No accepted ADR carries an enforce block — nothing to gate (documented, not enforced).${c.reset}`,
    );
    return true;
  }
  const suffix = suppressed ? ` ${c.dim}(${suppressed} baselined)${c.reset}` : "";
  if (ok) {
    console.log(
      `${c.green}✓ ${enforcedCount} enforced ADR(s) — no new violations${c.reset}${suffix}`,
    );
    return true;
  }
  const parts: string[] = [];
  if (liveViolations.length) parts.push(`${liveViolations.length} violation(s)`);
  if (liveGaps.length) parts.push(`${liveGaps.length} unprovable rule(s)`);
  console.log(
    `\n${c.red}${parts.join(" + ")} across ${enforcedCount} enforced ADR(s).${c.reset}${suffix}`,
  );
  return false;
}

/**
 * The `kit adr list` label. An accepted ADR with no `kit-enforce` rules but an `enforced_by`
 * list is held by those files (`adr check` fails if one is missing), so it is not labelled
 * "documented, not enforced": ADR-0009 printed that label above the two tests enforcing it.
 *
 * `gaps` is the number of gap findings `collectAdrFindings` (the gate's own function)
 * reports for this ADR: rules it cannot prove, such as a rule whose glob matches no file.
 * An ADR with a gap is not labelled "enforced": the list printed "enforced (1 rule)" for a
 * rule that `adr check` reported as checking nothing.
 */
export function adrListState(
  adr: Adr,
  gaps = 0,
): { label: string; tone: "green" | "yellow" | "dim" } {
  const n = adr.rules.length;
  const rules = `${n} rule${n === 1 ? "" : "s"}`;
  const problems = adr.enforceErrors.length;
  if (problems > 0) {
    const counted = `${problems} problem${problems === 1 ? "" : "s"}`;
    if (adr.status !== "accepted")
      return { label: `${adr.status}, enforce block invalid (${counted})`, tone: "yellow" };
    const partial = n > 0 ? `, ${rules} enforced` : "";
    return { label: `enforce block invalid (${counted}${partial})`, tone: "yellow" };
  }
  if (adrIsEnforced(adr) && gaps > 0)
    return { label: `${rules}, ${gaps} gap${gaps === 1 ? "" : "s"}`, tone: "yellow" };
  if (adrIsEnforced(adr)) return { label: `enforced (${rules})`, tone: "green" };
  if (adr.status !== "accepted") return { label: adr.status, tone: "dim" };
  if (adr.enforcedBy.length > 0) {
    const m = adr.enforcedBy.length;
    return {
      label: `enforced outside the grammar (${m} file${m === 1 ? "" : "s"})`,
      tone: "green",
    };
  }
  return { label: "documented, not enforced", tone: "yellow" };
}

/** `kit adr list`: each ADR, its label, where it is held, and what is wrong with it. */
function adrList(cwd: string): boolean {
  const adrs = loadAdrs(cwd);
  if (adrs.length === 0) {
    console.log(`${c.dim}No ADRs found in ${ADR_DIRS.join(" or ")}.${c.reset}`);
    return true;
  }
  // The gate's own findings, so the list and `adr check` cannot disagree about a rule.
  const { gaps } = collectAdrFindings(cwd);
  console.log(`${c.bold}ADRs${c.reset}`);
  for (const { adr, file } of adrs) {
    const own = gaps.filter((gap) => gap.adrId === adr.id);
    const { label, tone } = adrListState(adr, own.length);
    console.log(
      `  ${adr.id}  ${adr.title}  [${c[tone]}${label}${c.reset}]  ${c.dim}${file}${c.reset}`,
    );
    if (adr.owner.length > 0)
      console.log(`      ${c.dim}└ owner: ${adr.owner.join(", ")}${c.reset}`);
    for (const error of adr.enforceErrors) {
      console.log(`      ${c.yellow}└ ${file}:${error.line} ${error.message}${c.reset}`);
    }
    for (const gap of own) {
      console.log(`      ${c.yellow}└ ${gap.file}:${gap.line} ${gap.message}${c.reset}`);
    }
    // Where the claim is held when the grammar cannot hold it.
    const lead = adrIsEnforced(adr) ? "also enforced by" : "enforced by";
    for (const target of adr.enforcedBy) {
      console.log(`      ${c.dim}└ ${lead} ${target}${c.reset}`);
    }
  }
  return true;
}

export async function cmdAdr(): Promise<boolean> {
  const args = process.argv.slice(3);
  const sub =
    args[0] === "list" ||
    args[0] === "check" ||
    args[0] === "freeze" ||
    args[0] === "derive" ||
    args[0] === "new"
      ? args[0]
      : args[0]
        ? "help"
        : "check";
  const cwd = process.cwd();

  if (sub === "help") {
    console.log(`${c.bold}kit adr${c.reset} — enforce architecture decisions (ADR → gate)\n`);
    console.log("  kit adr list         ADRs + status + enforced/documented");
    console.log("  kit adr check        gate the repo on accepted ADRs' rules (default)");
    console.log("  kit adr new <title>  scaffold the next numbered ADR under docs/adr/");
    console.log("  kit adr freeze       snapshot current findings into the baseline");
    console.log(
      "  kit adr derive       propose ADRs the code already obeys, each verified against the repo",
    );
    console.log(
      `\n  ${c.dim}derive: --root <dir> --min-support <n> --json --emit <from>/<to>${c.reset}`,
    );
    return true;
  }

  if (sub === "new") {
    const { adrNew } = await import("./adr-new.js");
    return adrNew(cwd, args.slice(1));
  }

  if (sub === "derive") {
    // One module deeper so `kit adr derive`'s flags stay out of review/baseline/standards
    // (see src/commands/adr-derive.ts) — and so `adr check` never loads the repo map.
    const { adrDerive } = await import("./adr-derive.js");
    return adrDerive(cwd);
  }

  if (sub === "list") return adrList(cwd);

  if (sub === "freeze") {
    const { loadBaseline, saveBaseline, BASELINE_FILE } = await import("../baseline.js");
    const baseline = await loadBaseline(cwd);
    const total = freezeAdrBaseline(baseline, cwd);
    await saveBaseline(baseline, cwd);
    console.log(
      `${c.green}✓${c.reset} Wrote ${BASELINE_FILE} — ${total} ADR finding(s) frozen. Future runs gate only on NEW findings.`,
    );
    return true;
  }

  return adrCheck(cwd);
}
