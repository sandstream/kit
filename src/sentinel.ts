/**
 * Sentinel layer 2 — the agent-agnostic responder.
 *
 * kit PROPOSES, any agent DISPOSES, any scheduler TRIGGERS. This module is the
 * "propose" half: it deterministically turns red findings (layer 1) into a typed
 * remediation-proposal document. kit never calls an LLM and never opens a PR/issue
 * — `kit sentinel run --json` emits the proposals; whichever agent (Claude Code,
 * Codex, Cursor, …) reads the stable JSON and performs the writes with its own
 * model + creds. The JSON contract is the agnostic seam.
 *
 * See docs/specs/2026-06-23-sentinel-layer2-responder.md.
 */
import { isDeepStrictEqual } from "node:util";
import { lstatSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { parse, TomlError } from "smol-toml";
import { falsePositiveMarkSchema } from "./finding-evidence.js";
import type { HealthFinding } from "./health.js";
import { validatedFindingLabel } from "./reported-source-evidence.js";
import { readRegularFileBytesIfPresent } from "./upstream-safe-read.js";

export type FindingClass = "code" | "human" | "noise";
export type Artifact = "draft-pr" | "issue" | "suppression-pr";

/** Normalized red finding (the responder's input — source-agnostic). */
export interface RedFinding {
  id: string; // stable; the dedup + suppression key
  class: FindingClass;
  title: string;
  detail?: string;
}

export interface Proposal {
  findingId: string;
  class: FindingClass;
  artifact: Artifact;
  title: string;
  body: string;
  branch?: string;
  labels: string[];
  suggestedCommands?: string[];
  /** true = an artifact with this finding's marker is already open; null = not checked. */
  alreadyOpen: boolean | null;
}

/** The body marker that makes an artifact dedup-able + traceable to its finding. */
export function findingMarker(id: string): string {
  return `<!-- kit-sentinel:${id} -->`;
}

export function artifactForClass(c: FindingClass): Artifact {
  return c === "code" ? "draft-pr" : c === "human" ? "issue" : "suppression-pr";
}

function slug(id: string): string {
  return id
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 50);
}

/** Map a layer-1 health finding to the normalized responder shape (red only). */
export function healthToRedFindings(findings: HealthFinding[]): RedFinding[] {
  return findings
    .filter((f) => f.status === "red")
    .map((f) => ({
      id: `health:${f.sensor}`,
      // unclassified red defaults to `human` (needs a person to look), never `noise`.
      class: (f.suggestedClass ?? "human") as FindingClass,
      title: f.title,
      detail: f.detail,
    }));
}

/** One finding → one typed proposal (pure). */
export function buildProposal(f: RedFinding): Proposal {
  const artifact = artifactForClass(f.class);
  const marker = findingMarker(f.id);
  const body = [
    f.detail ?? f.title,
    "",
    marker,
    "",
    "_Proposed by `kit sentinel` (layer 2). kit detects deterministically; you (the agent) make the change and open this artifact._",
  ].join("\n");
  const proposal: Proposal = {
    findingId: f.id,
    class: f.class,
    artifact,
    title: artifact === "suppression-pr" ? `chore(sentinel): suppress ${f.id}` : f.title,
    body,
    labels: ["kit-sentinel", f.class],
    alreadyOpen: null,
  };
  if (artifact !== "issue") proposal.branch = `kit/sentinel/${slug(f.id)}`;
  if (artifact === "suppression-pr") {
    proposal.suggestedCommands = [
      `Add a [[suppress]] table to ${SUPPRESS_FILE} with id = ${JSON.stringify(f.id)} and a reviewed reason of at least eight characters.`,
    ];
  }
  return proposal;
}

/** Findings (minus suppressed) → proposals. Pure. */
export function buildProposals(
  findings: RedFinding[],
  suppressed: ReadonlySet<string> = new Set(),
): Proposal[] {
  return findings.filter((f) => !suppressed.has(f.id)).map(buildProposal);
}

/** Mark proposals whose finding already has an open artifact (null openMarkers = not checked). */
export function applyDedup(
  proposals: Proposal[],
  openMarkers: ReadonlySet<string> | null,
): Proposal[] {
  return proposals.map((p) => ({
    ...p,
    alreadyOpen: openMarkers ? openMarkers.has(p.findingId) : null,
  }));
}

const SUPPRESS_FILE = ".kit/sentinel-suppress.toml";

type MarkSource = { file: string; key: string; line?: number };
type AppliedSuppression = MarkSource & { id: string };
type SuppressionIssue = MarkSource & { kind: keyof typeof ISSUE_DETAILS; detail: string };
type Suppressions = { marks: Map<string, AppliedSuppression>; issues: SuppressionIssue[] };

const ISSUE_DETAILS = {
  "legacy-id": "Add a reviewed reason of at least eight characters to this legacy suppression ID.",
  "duplicate-id": "Keep one reviewed suppression mark per finding ID.",
  "invalid-mark": "Provide one finding ID and a reason of at least eight characters.",
  "malformed-file": "Correct the TOML suppression file.",
  "unreadable-file": "Check that the suppression file is a readable regular file.",
};

function suppressionIssue(kind: SuppressionIssue["kind"], source: MarkSource): SuppressionIssue {
  return { ...source, kind, detail: ISSUE_DETAILS[kind] };
}

function fileIssue(kind: SuppressionIssue["kind"], line?: number): Suppressions {
  const source = { file: SUPPRESS_FILE, key: "suppress", ...(line && { line }) };
  return { marks: new Map(), issues: [suppressionIssue(kind, source)] };
}

function markRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

const MARK_TABLE = /^[ \t]*\[\[[ \t]*(?:suppress|"suppress"|'suppress')[ \t]*\]\][ \t]*(?:#.*)?$/;
const WITNESS = "__kit_sentinel_source_line";

function witnessedLine(value: unknown, original: unknown): number | undefined {
  if (!markRecord(value) || !markRecord(original)) return undefined;
  const { [WITNESS]: line, ...fields } = value;
  if (
    typeof line !== "number" ||
    !Number.isSafeInteger(line) ||
    line < 1 ||
    !isDeepStrictEqual(Object.entries(fields), Object.entries(original))
  )
    return undefined;
  return line;
}

/** Reparse annotations on table headers so a lookalike in a string cannot supply a line. */
function tableLines(toml: string, items: unknown[]): (number | undefined)[] {
  const text = toml
    .split(/\r?\n/)
    .map((line, index) => (MARK_TABLE.test(line) ? `${line}\n${WITNESS} = ${index + 1}` : line))
    .join("\n");
  if (text === toml) return [];
  try {
    const marked = parse(text).suppress;
    if (!Array.isArray(marked) || marked.length !== items.length) return [];
    return items.map((item, index) => witnessedLine(marked[index], item));
  } catch {
    return [];
  }
}

function markId(item: unknown): string | undefined {
  return validatedFindingLabel(markRecord(item) ? item.id : item);
}

function markProblem(item: unknown, id: string | undefined, repeated: boolean) {
  if (typeof item === "string") return "legacy-id";
  if (repeated) return "duplicate-id";
  if (!id || !markRecord(item) || !Object.hasOwn(item, "id")) return "invalid-mark";
  const { id: _, ...mark } = item;
  return falsePositiveMarkSchema.safeParse(mark).success ? undefined : "invalid-mark";
}

function countMarkIds(ids: readonly (string | undefined)[]): Map<string, number> {
  const counts = new Map<string, number>();
  for (const id of ids) if (id) counts.set(id, (counts.get(id) ?? 0) + 1);
  return counts;
}

function recordSuppression(
  result: Suppressions,
  entry: { index: number; item: unknown; id: string | undefined; line: number | undefined },
  repeated: boolean,
): void {
  const source = {
    file: SUPPRESS_FILE,
    key: `suppress[${entry.index}]`,
    ...(entry.line && { line: entry.line }),
  };
  const problem = markProblem(entry.item, entry.id, repeated);
  if (problem) result.issues.push(suppressionIssue(problem, source));
  else if (entry.id) result.marks.set(entry.id, { ...source, id: entry.id });
}

/** Validate reviewed marks. Legacy and ambiguous entries leave their proposals visible. */
export function parseSuppressions(toml: string): Suppressions {
  let items: unknown;
  try {
    items = parse(toml).suppress;
  } catch (error) {
    return fileIssue("malformed-file", error instanceof TomlError ? error.line : undefined);
  }
  const result: Suppressions = { marks: new Map(), issues: [] };
  if (items === undefined) return result;
  if (!Array.isArray(items)) return fileIssue("invalid-mark");
  const lines = tableLines(toml, items);
  const ids = items.map(markId);
  const counts = countMarkIds(ids);
  for (const [index, item] of items.entries()) {
    const id = ids[index];
    recordSuppression(
      result,
      { index, item, id, line: lines[index] },
      id !== undefined && (counts.get(id) ?? 0) > 1,
    );
  }
  return result;
}

function readSuppressions(cwd: string): Suppressions {
  const path = resolve(cwd, SUPPRESS_FILE);
  let bytes: Buffer | null;
  try {
    const parent = lstatSync(dirname(path), { throwIfNoEntry: false });
    if (parent && !parent.isDirectory()) return fileIssue("unreadable-file");
    bytes = readRegularFileBytesIfPresent(path);
    if (bytes === null && lstatSync(path, { throwIfNoEntry: false })) {
      return fileIssue("unreadable-file");
    }
  } catch {
    return fileIssue("unreadable-file");
  }
  try {
    return parseSuppressions(bytes ? new TextDecoder("utf-8", { fatal: true }).decode(bytes) : "");
  } catch {
    return fileIssue("malformed-file");
  }
}

export interface SentinelDeps {
  /** Gather the current red findings (layer 1). */
  gatherRed(): Promise<RedFinding[]>;
  /** Markers of findings that already have an open artifact (null = couldn't check). */
  openMarkers(): Promise<ReadonlySet<string> | null>;
}

export type SentinelRunResult = {
  proposals: Proposal[];
  appliedSuppressions: AppliedSuppression[];
  suppressionIssues: SuppressionIssue[];
};

/** Report which marks applied, any problems, and the proposals that remain. */
export async function runSentinel(cwd: string, deps: SentinelDeps): Promise<SentinelRunResult> {
  const { marks, issues } = readSuppressions(cwd);
  const findings = await deps.gatherRed();
  const observed = new Set(findings.map(({ id }) => id));
  const appliedSuppressions = [...marks].filter(([id]) => observed.has(id)).map(([, mark]) => mark);
  const proposals = buildProposals(findings, new Set(marks.keys()));
  return {
    proposals: applyDedup(proposals, await deps.openMarkers()),
    appliedSuppressions,
    suppressionIssues: issues,
  };
}

// ── Layer 3: scheduling + surfacing (#53) ──────────────────────────────────
// L2 produces proposals on demand; L3 makes them RECUR (a scheduler) and makes
// the result VISIBLE between runs (a cached summary a SessionStart hook reads).
// Both halves stay zero-LLM + agent-agnostic: `kit sentinel install` scaffolds a
// scheduler that runs `kit sentinel run --json`; any agent (or the job itself)
// acts on that JSON. Nothing here opens an artifact or needs creds.

/** Repo-relative path to the cached summary the SessionStart surface reads. */
export const SENTINEL_CACHE = ".kit/sentinel.json";

/** A compact, serialisable digest of a proposal set — what L3 caches + surfaces. */
export interface SentinelSummary {
  total: number;
  fresh: number;
  byClass: Record<FindingClass, number>;
  /** When the run that wrote this finished (ISO time). Absent in a file from kit 7.14 or earlier. */
  at?: string;
}

/** Digest proposals for caching/surfacing (pure). `fresh` = not already open. */
export function proposalSummary(proposals: Proposal[], now?: Date): SentinelSummary {
  const byClass: Record<FindingClass, number> = { code: 0, human: 0, noise: 0 };
  let fresh = 0;
  for (const p of proposals) {
    byClass[p.class]++;
    if (p.alreadyOpen !== true) fresh++;
  }
  return { total: proposals.length, fresh, byClass, ...(now && { at: now.toISOString() }) };
}

/** Whole days since the last run that finished, or null when the file does not say. */
function sentinelAgeDays(s: SentinelSummary | null | undefined, now: Date): number | null {
  const at = Date.parse(s?.at ?? "");
  return Number.isNaN(at) ? null : Math.max(0, Math.floor((now.getTime() - at) / 86_400_000));
}

/**
 * One-line SessionStart surface, e.g. `[sentinel · 3 fresh, 1 need you]`; null = stay quiet. A result
 * more than a week old says so, since the schedule kit writes is weekly.
 */
export function sentinelStatusLine(
  s: SentinelSummary | null | undefined,
  now: Date = new Date(),
): string | null {
  if (!s || s.fresh === 0) return null;
  const human = s.byClass.human > 0 ? `, ${s.byClass.human} need you` : "";
  const days = sentinelAgeDays(s, now) ?? 0;
  const age = days > 7 ? `, last run ${days} days ago` : "";
  return `[sentinel · ${s.fresh} fresh${human}${age}]`;
}

/**
 * GitHub Actions workflow that recurs `kit sentinel run` (#53 L3 scheduler).
 * Read-only by default: it emits the proposal JSON; an agent step acts on it.
 * GHA expression syntax is backslash-escaped so it survives the template literal.
 */
export function sentinelWorkflow(schedule = "0 7 * * 1"): string {
  return `# Generated by \`kit sentinel install\` — layer-3 scheduler (#53).
# Recurs the agent-agnostic responder; an agent (or a downstream step) acts on the JSON.
name: kit-sentinel
on:
  schedule:
    - cron: "${schedule}"
  workflow_dispatch: {}
permissions:
  contents: read
  issues: write
  pull-requests: write
jobs:
  sentinel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - name: kit sentinel run
        run: npx --yes sandstream-kit sentinel run --json | tee sentinel.json
        env:
          GH_TOKEN: \${{ github.token }}
`;
}
