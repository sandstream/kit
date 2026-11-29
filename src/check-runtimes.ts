/**
 * Runtime currency for `kit check`: a row per Node, PHP or Python interpreter the project uses.
 * A tools row that says `node 24.13.1 (need 24)` compared only the major, so it stayed green for a
 * release line that had a security fix. This reads the vendors' release data and answers per
 * runtime: a security release the installed version lacks, or an end-of-life line, is a failure; a
 * plain patch is a warning; and a source that holds nothing current is `unverified`, a warning that
 * is never green. `kit check` stays offline-safe: it reads the cache only (filled by `kit upstream
 * check`, or by `kit check --online`), and a cache older than a day counts as absent.
 */
import type { SecurityCheckResult } from "./check-security.js";
import { validatedFindingLabel } from "./reported-source-evidence.js";
import { assessFromLookup, serviceFor } from "./upstream-runtime-report.js";
import {
  detectRuntimes,
  lineEndOfLife,
  readInstalledVersion,
  RUNTIME_SPECS,
} from "./upstream-runtimes.js";
import type { RuntimeAssessment, RuntimeSpec } from "./upstream-runtimes.js";
import { lookupUpstream } from "./upstream-sources.js";
import type {
  ReleaseInfo,
  SourceResult,
  UpstreamLookup,
  UpstreamService,
} from "./upstream-sources.js";

const GATE_TTL_MS = 24 * 60 * 60 * 1000;
const VERSION = /^\d{1,9}\.\d{1,9}\.\d{1,9}$/;
const ADVISORY = /\b(?:CVE-\d{4}-\d{4,10}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/gi;

export interface RuntimeCheckDeps {
  readInstalled?: (spec: RuntimeSpec, root: string) => Promise<string | null>;
  lookup?: (
    service: UpstreamService,
    opts: { cacheOnly: boolean; ttlMs: number },
  ) => Promise<UpstreamLookup>;
  now?: () => number;
  /** Fetch instead of reading the cache only. CI uses this; a normal run does not. */
  online?: boolean;
}

const BREW: Record<string, string> = { node: "node", php: "php", python: "python@3" };

function upgradeHint(spec: RuntimeSpec, latest: string): string {
  return `mise install ${spec.id}@${latest}  (or: brew upgrade ${BREW[spec.id]})`;
}

function advisoryIds(text: string): string[] {
  return [...new Set((text.match(ADVISORY) ?? []).map((id) => id.toUpperCase()))];
}

function publisherDate(value: unknown): string | undefined {
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z)?$/.test(value)
  )
    return undefined;
  const at = Date.parse(value);
  const date = value.slice(0, 10);
  return Number.isFinite(at) && new Date(at).toISOString().slice(0, 10) === date ? date : undefined;
}

function expectedSource<T>(sources: SourceResult<T>[], name: string): SourceResult<T> | undefined {
  if (!Array.isArray(sources)) return undefined;
  const matched = sources.filter(
    (source) => source?.name === name && typeof source.ok === "boolean",
  );
  return matched.length === 1 ? matched[0] : undefined;
}

function releaseRecord(release: ReleaseInfo): boolean {
  return (
    typeof release?.tag === "string" &&
    release.tag.length <= 128 &&
    typeof release.body === "string" &&
    typeof release.prerelease === "boolean"
  );
}

function publisherReleases(spec: RuntimeSpec, lookup: UpstreamLookup) {
  const feed = expectedSource(lookup.github, spec.github);
  const raw = feed?.ok && Array.isArray(feed.releases) ? feed.releases : undefined;
  const byTag = new Map<string, ReleaseInfo | null>();
  for (const release of raw ?? []) {
    if (releaseRecord(release)) byTag.set(release.tag, byTag.has(release.tag) ? null : release);
  }
  const releases = [...byTag.values()].filter((release) => release !== null);
  return { releases, incomplete: raw === undefined || raw.length !== releases.length };
}

function publisherTags(spec: RuntimeSpec, lookup: UpstreamLookup) {
  const feed = expectedSource(lookup.tags, spec.github);
  const raw = feed?.ok && Array.isArray(feed.tags) ? feed.tags : undefined;
  const tags = raw?.filter((tag) => typeof tag === "string" && tag.length <= 128) ?? [];
  return { tags, incomplete: raw === undefined || raw.length !== tags.length };
}

function publisherSchedule(
  spec: RuntimeSpec,
  installed: string | null,
  lookup: UpstreamLookup,
  now: number,
) {
  if (!spec.schedule) return { files: [], end: undefined, incomplete: false };
  const { repo, path } = spec.schedule;
  const file = expectedSource(lookup.files, `${repo}:${path}`);
  const line =
    file?.ok && typeof file.text === "string" && installed
      ? lineEndOfLife(spec, installed, file.text, now)
      : null;
  const end = publisherDate(line?.end);
  return { files: file?.ok && end ? [file] : [], end, incomplete: end === undefined };
}

function publisherInputs(
  spec: RuntimeSpec,
  installed: string | null,
  lookup: UpstreamLookup,
  now: number,
) {
  const releases = spec.source === "releases" ? publisherReleases(spec, lookup) : undefined;
  const tags = spec.source === "tags" ? publisherTags(spec, lookup) : undefined;
  const schedule = publisherSchedule(spec, installed, lookup, now);
  const verified: UpstreamLookup = {
    status: lookup.status,
    npm: [],
    github: releases ? [{ name: spec.github, ok: true, releases: releases.releases }] : [],
    tags: tags ? [{ name: spec.github, ok: true, tags: tags.tags }] : [],
    files: schedule.files,
  };
  return {
    assessment: assessFromLookup(spec, installed, verified, now),
    releases: releases?.releases ?? [],
    scheduleEnd: schedule.end,
    incomplete: Boolean(releases?.incomplete || tags?.incomplete || schedule.incomplete),
  };
}

function releaseLabel(spec: RuntimeSpec, release: ReleaseInfo): string {
  const publicUrl = `https://github.com/${spec.github}/releases/tag/${release.tag}`;
  const date = publisherDate(release.publishedAt);
  return [
    `${spec.github} release ${release.tag}`,
    date && `published ${date}`,
    release.url === publicUrl && publicUrl,
  ]
    .filter(Boolean)
    .join(" ");
}

function publicationLabels(spec: RuntimeSpec, tag: string, releases: ReleaseInfo[]): string[] {
  if (spec.source === "tags") return [`${spec.github} tag ${tag}`];
  const release = releases.find((record) => !record.prerelease && record.tag === tag);
  return release ? [releaseLabel(spec, release)] : [];
}

function securityReleaseWitnesses(assessment: RuntimeAssessment, releases: ReleaseInfo[]) {
  if (assessment.verdict !== "security release available") return [];
  // Display excerpts establish the selected tag. Advisory IDs come from the complete note.
  const tags = new Set(assessment.evidence.map((line) => line.split(": ", 1)[0]));
  return releases
    .filter((release) => !release.prerelease && tags.has(release.tag))
    .map((release) => ({ release, advisories: advisoryIds(release.body) }));
}

function securityEvidence(c: RowContext): string[] {
  return c.securityReleases.flatMap(({ release, advisories }) => [
    releaseLabel(c.spec, release),
    ...advisories.map((id) => `${c.spec.github} ${release.tag} advisory ${id}`),
  ]);
}

function securityDetail(c: RowContext): string {
  const advisories = new Set(c.securityReleases.flatMap((witness) => witness.advisories));
  return `${c.label}: security release available. ${c.a.latest} is the latest patch in publisher data. ${[...advisories].join(", ")}`.trimEnd();
}

function scheduleEvidence(c: RowContext, end: string | undefined): string[] {
  if (!c.spec.schedule || !end || !c.installed) return [];
  const { repo, path } = c.spec.schedule;
  return [
    `${repo}:${path} v${c.installed.split(".")[0]} end ${end}`,
    `https://api.github.com/repos/${repo}/contents/${path}`,
  ];
}

interface RowContext {
  spec: RuntimeSpec;
  label: string;
  name: string;
  a: RuntimeAssessment;
  installed: string | null;
  securityReleases: ReturnType<typeof securityReleaseWitnesses>;
}

const FIX_CACHE = "kit upstream check  (fills the cache), or kit check --online";

function unverified(c: RowContext, why: string): SecurityCheckResult {
  return {
    category: "supply-chain",
    name: c.name,
    status: "warn",
    severity: "medium",
    scanIncomplete: true,
    evidenceStatus: "unavailable",
    detail: `${c.label}: unverified, ${why}`,
    suggestion: FIX_CACHE,
  };
}

/** One builder per verdict. A verdict with no builder is unverified, so a new one cannot read as green. */
const BUILDERS: Partial<
  Record<RuntimeAssessment["verdict"], (c: RowContext) => SecurityCheckResult>
> = {
  "end of life": (c) => ({
    category: "supply-chain",
    name: c.name,
    status: "fail",
    severity: "high",
    detail: `${c.label}: ${c.a.evidence[0] ?? "end of life"}`,
    suggestion: `move to a supported ${c.spec.label} release line: mise use ${c.spec.id}@<supported>`,
  }),
  "security release available": (c) => ({
    category: "supply-chain",
    name: c.name,
    status: "fail",
    severity: "high",
    detail: securityDetail(c),
    suggestion: upgradeHint(c.spec, c.a.latest ?? "latest"),
  }),
  "patch available": (c) => ({
    category: "supply-chain",
    name: c.name,
    status: "warn",
    severity: "low",
    detail: `${c.label}: ${c.a.latest} is out${c.a.detail ? ` (${c.a.detail})` : ""}`,
    suggestion: upgradeHint(c.spec, c.a.latest ?? "latest"),
  }),
  current: (c) => ({
    category: "supply-chain",
    name: c.name,
    status: "pass",
    detail: `${c.label} has no newer patch in publisher data${c.a.supportedUntil ? `, supported until ${c.a.supportedUntil}` : ""}`,
  }),
};

const FINDING_RULES = {
  "end of life": "end-of-life",
  "security release available": "security-release",
  "patch available": "patch",
} as const;

function evidenceFor(c: RowContext, inputs: ReturnType<typeof publisherInputs>) {
  if (c.a.verdict === "end of life") return scheduleEvidence(c, inputs.scheduleEnd);
  if (c.a.verdict === "security release available") return securityEvidence(c);
  return c.a.latest
    ? publicationLabels(c.spec, `${c.spec.tagPrefix}${c.a.latest}`, inputs.releases)
    : [];
}

function findingRow(
  c: RowContext,
  row: SecurityCheckResult,
  rule: string,
  inputs: ReturnType<typeof publisherInputs>,
): SecurityCheckResult {
  const witnesses = evidenceFor(c, inputs);
  const patterns = [`runtime-${c.spec.id}-${rule}`, `installed ${c.label}`, ...witnesses];
  const reported = patterns.flatMap((value) => {
    const pattern = validatedFindingLabel(value);
    return pattern ? [{ pattern }] : [];
  });
  const invalid = witnesses.length === 0 || reported.length !== patterns.length;
  return {
    ...row,
    hasFindings: true,
    expectedReportedFindingCount: 1,
    findingSources: [
      { severity: row.severity, evidence: { status: invalid ? "invalid" : "missing", reported } },
    ],
    ...(inputs.incomplete || invalid ? { scanIncomplete: true, evidenceStatus: "partial" } : {}),
  };
}

function rowFor(
  spec: RuntimeSpec,
  installed: string | null,
  lookup: UpstreamLookup,
  now: number,
): SecurityCheckResult {
  const inputs = publisherInputs(spec, installed, lookup, now);
  const a = inputs.assessment;
  const c: RowContext = {
    spec,
    a,
    installed,
    securityReleases: securityReleaseWitnesses(a, inputs.releases),
    name: `runtime: ${spec.id}`,
    label: `${spec.label} ${installed ?? "?"}`,
  };
  if (lookup.status === "skipped") return unverified(c, "upstream lookup skipped");
  if (a.verdict === "current" && inputs.incomplete)
    return unverified(c, "publisher coverage could not be verified");
  const build = BUILDERS[a.verdict];
  if (!build) return unverified(c, a.detail ?? "no current data");
  const row = build(c);
  if (!(a.verdict in FINDING_RULES)) return row;
  return findingRow(c, row, FINDING_RULES[a.verdict as keyof typeof FINDING_RULES], inputs);
}

export async function checkRuntimes(
  root: string,
  deps: RuntimeCheckDeps = {},
): Promise<SecurityCheckResult[]> {
  const readInstalled = deps.readInstalled ?? readInstalledVersion;
  const lookup =
    deps.lookup ??
    ((service: UpstreamService, opts: { cacheOnly: boolean; ttlMs: number }) =>
      lookupUpstream(service, { cacheOnly: opts.cacheOnly, ttlMs: opts.ttlMs }));
  const now = deps.now ?? Date.now;
  const rows: SecurityCheckResult[] = [];
  for (const detected of detectRuntimes(root)) {
    const spec = RUNTIME_SPECS.find((s) => s.id === detected.id) as RuntimeSpec;
    const read = await readInstalled(spec, root);
    const installed = read !== null && VERSION.test(read) ? read : null;
    const found = await lookup(serviceFor(spec), {
      cacheOnly: deps.online !== true,
      ttlMs: GATE_TTL_MS,
    });
    rows.push(rowFor(spec, installed, found, now()));
  }
  return rows;
}
