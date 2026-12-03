/**
 * Today's evidence about a release kit once passed, for `kit triage review`.
 *
 * It asks the same hosts triage asked, through the same helpers: the npm registry or PyPI index
 * (`registrySource`, mirrors and air-gap included), OSV (`osvLookup`, `KIT_OSV_API`), and the
 * GitHub API for a release asset (`registryBase`, `KIT_GITHUB_API`). No other host.
 *
 * One rule runs through it, the one triage keeps: a probe that could not run is a gap with its
 * reason, never a clean answer.
 */
import { githubReleaseAsset } from "./release-url.js";
import { pipName } from "./triage-cooling-pypi.js";
import {
  npmName,
  registrySource,
  type AirGapView,
  type CoolingDeps,
  type RegistryDoc,
} from "./triage-cooling.js";
import { osvLookup, plain, registryBase } from "./triage-registry.js";

export interface ReviewDeps extends CoolingDeps {
  /** GET a registry document with its status, or null when it could not be read at all. */
  getDoc: (url: string) => Promise<RegistryDoc | null>;
}

/** One finding against a passed release. `date` is null when the source publishes none. */
export interface Evidence {
  kind: "malicious" | "withdrawn";
  detail: string;
  date: string | null;
  /** When `date` is null: a time the event happened no later than (npm's `time.modified`). */
  noLaterThan?: string;
}

/** What the probes found, and the checks that could not run. */
export interface Probe {
  evidence: Evidence[];
  gaps: string[];
}

/** The exact release a PASS row names. */
export interface Identity {
  ecosystem: "npm" | "pip" | "release";
  name: string;
  version: string;
  /** The asset name, for a GitHub release asset. */
  asset?: string;
  owner?: string;
  repo?: string;
}

export interface ReceiptRow {
  type: string;
  target: string;
  triagedSpec?: string;
  version?: string;
}

const NPM_EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const PIP_EXACT = /^[0-9][0-9A-Za-z.!+-]*$/;

function npmExact(spec: string | undefined): string | null {
  if (!spec) return null;
  const at = spec.lastIndexOf("@");
  const tail = at > 0 ? spec.slice(at + 1) : "";
  return NPM_EXACT.test(tail) ? tail : null;
}

function pipExact(spec: string | undefined): string | null {
  const m = spec ? /==\s*([^\s,;]+)\s*$/.exec(spec) : null;
  return m && PIP_EXACT.test(m[1]) ? m[1] : null;
}

const NO_VERSION =
  "the receipt names no exact version (a bare name was triaged at whatever version was newest)";

function npmIdentity(row: ReceiptRow): Identity | string {
  const name = npmName(row.target);
  if (!name) return "the target is not an npm package name";
  const version = row.version ?? npmExact(row.triagedSpec) ?? npmExact(row.target);
  return version ? { ecosystem: "npm", name, version } : NO_VERSION;
}

function pipIdentity(row: ReceiptRow): Identity | string {
  const name = pipName(row.target);
  if (!name) return "the target is not a PyPI distribution name";
  const version = row.version ?? pipExact(row.triagedSpec) ?? pipExact(row.target);
  return version ? { ecosystem: "pip", name, version } : NO_VERSION;
}

function releaseIdentity(row: ReceiptRow): Identity | string {
  const gh = githubReleaseAsset(row.target);
  if (!gh) return "a release outside GitHub has no release record kit can read again";
  if (!gh.tag) return "a latest/download URL names no tag";
  const name = `${gh.owner}/${gh.repo}`;
  return {
    ecosystem: "release",
    name,
    version: gh.tag,
    asset: gh.asset,
    owner: gh.owner,
    repo: gh.repo,
  };
}

/** The exact release a row names, or why it cannot be re-queried. */
export function rowIdentity(row: ReceiptRow): Identity | string {
  if (row.type === "npm") return npmIdentity(row);
  if (row.type === "pip") return pipIdentity(row);
  if (row.type === "release") return releaseIdentity(row);
  if (row.type === "skill") return "a skill has no registry identity to re-query";
  return `kit does not re-query ${plain(row.type)} receipts`;
}

interface OsvRecord {
  id: string;
  published?: unknown;
  withdrawn?: unknown;
}

/** OSV `MAL-` records for the exact version, through the lookup triage uses. */
async function osvEvidence(id: Identity, deps: ReviewDeps, air: AirGapView): Promise<Probe> {
  const lookup = osvLookup(deps, air.enabled, id.ecosystem === "npm" ? "npm" : "PyPI");
  if (typeof lookup !== "function") return { evidence: [], gaps: [`OSV: ${lookup.skipped}`] };
  const vulns = (await lookup(id.name, id.version)) as OsvRecord[] | null;
  if (vulns === null) return { evidence: [], gaps: ["OSV could not be queried"] };
  const evidence = vulns
    .filter((v) => v.id.startsWith("MAL-") && !v.withdrawn)
    .map((v) => ({
      kind: "malicious" as const,
      detail: `${plain(v.id)} (OSV)`,
      date: typeof v.published === "string" ? v.published : null,
    }));
  return { evidence, gaps: [] };
}

type DocRead = { body: Record<string, unknown> } | { evidence: Evidence } | { gap: string };

/** Read one registry document: a 404 is the package withdrawn, any other failure a gap. */
async function readDoc(url: string, deps: ReviewDeps, gone: string): Promise<DocRead> {
  const doc = await deps.getDoc(url);
  if (!doc) return { gap: "the registry could not be read" };
  if (doc.status === 404) return { evidence: { kind: "withdrawn", detail: gone, date: null } };
  if (doc.status < 200 || doc.status >= 300 || !doc.body || typeof doc.body !== "object") {
    return { gap: `the registry answered HTTP ${doc.status}` };
  }
  return { body: doc.body as Record<string, unknown> };
}

function fromRead(read: Exclude<DocRead, { body: unknown }>): Probe {
  return "gap" in read
    ? { evidence: [], gaps: [read.gap] }
    : { evidence: [read.evidence], gaps: [] };
}

/** npm: the package unpublished, the version removed, or the version deprecated. */
function npmWithdrawn(body: Record<string, unknown>, version: string): Probe {
  const time = (body.time ?? {}) as Record<string, unknown>;
  const unpublished = time.unpublished as { time?: unknown } | undefined;
  if (unpublished) {
    const date = typeof unpublished.time === "string" ? unpublished.time : null;
    return { evidence: [{ kind: "withdrawn", detail: "package unpublished", date }], gaps: [] };
  }
  const meta = (body.versions as Record<string, { deprecated?: unknown }> | undefined)?.[version];
  // A deprecation or removal changes the document, so it happened no later than `modified`.
  const bound = typeof time.modified === "string" ? { noLaterThan: time.modified } : {};
  if (!meta) {
    if (typeof time[version] !== "string") {
      return { evidence: [], gaps: [`the registry has no record of version ${plain(version)}`] };
    }
    return {
      evidence: [{ kind: "withdrawn", detail: "version unpublished", date: null, ...bound }],
      gaps: [],
    };
  }
  if (typeof meta.deprecated === "string" && meta.deprecated) {
    const detail = `deprecated: ${plain(meta.deprecated)}`;
    return { evidence: [{ kind: "withdrawn", detail, date: null, ...bound }], gaps: [] };
  }
  return { evidence: [], gaps: [] };
}

/** PyPI: the version gone from the index, or every file of it yanked. */
function pipWithdrawn(body: Record<string, unknown>, version: string): Probe {
  const releases = body.releases as Record<string, unknown> | undefined;
  if (!releases || typeof releases !== "object") {
    return { evidence: [], gaps: ["the index answer has no release list"] };
  }
  const files = releases[version];
  if (!Array.isArray(files) || files.length === 0) {
    return { evidence: [{ kind: "withdrawn", detail: "release removed", date: null }], gaps: [] };
  }
  const all = files as { yanked?: unknown; yanked_reason?: unknown }[];
  if (!all.every((f) => f?.yanked === true)) return { evidence: [], gaps: [] };
  const reason = all.find((f) => typeof f.yanked_reason === "string" && f.yanked_reason);
  const detail = `yanked${reason ? `: ${plain(String(reason.yanked_reason))}` : ""}`;
  return { evidence: [{ kind: "withdrawn", detail, date: null }], gaps: [] };
}

async function registryEvidence(id: Identity, deps: ReviewDeps, air: AirGapView): Promise<Probe> {
  const source = registrySource(id.ecosystem, id.name, deps, air);
  if ("skip" in source) return { evidence: [], gaps: [`registry: ${source.skip}`] };
  const read = await readDoc(source.url, deps, "package no longer served by the registry");
  if (!("body" in read)) return fromRead(read);
  return id.ecosystem === "npm"
    ? npmWithdrawn(read.body, id.version)
    : pipWithdrawn(read.body, id.version);
}

/** GitHub: the release deleted, the asset gone from it, or the release marked pre-release now. */
async function releaseEvidence(id: Identity, deps: ReviewDeps, air: AirGapView): Promise<Probe> {
  const env = { ...air.mirrors, ...deps.env };
  const base = registryBase({ ...deps, env }, air, "KIT_GITHUB_API", "https://api.github.com");
  if (!base) return { evidence: [], gaps: ["air-gap is on and no KIT_GITHUB_API mirror is named"] };
  const path = [id.owner!, id.repo!].map(encodeURIComponent).join("/");
  const url = `${base}/repos/${path}/releases/tags/${encodeURIComponent(id.version)}`;
  const read = await readDoc(url, deps, "release no longer served (deleted)");
  if (!("body" in read)) return fromRead(read);
  const assets = Array.isArray(read.body.assets) ? (read.body.assets as { name?: unknown }[]) : [];
  if (!assets.some((a) => a?.name === id.asset)) {
    return {
      evidence: [{ kind: "withdrawn", detail: "asset removed from the release", date: null }],
      gaps: [],
    };
  }
  if (read.body.prerelease === true) {
    return {
      evidence: [],
      gaps: ["marked pre-release now; the receipt does not say whether it was at PASS"],
    };
  }
  return { evidence: [], gaps: [] };
}

/** Every probe for one identity. A release asset has no advisory source (as in triage). */
export async function probe(id: Identity, deps: ReviewDeps, air: AirGapView): Promise<Probe> {
  const parts =
    id.ecosystem === "release"
      ? [await releaseEvidence(id, deps, air)]
      : await Promise.all([registryEvidence(id, deps, air), osvEvidence(id, deps, air)]);
  return {
    evidence: parts.flatMap((p) => p.evidence),
    gaps: parts.flatMap((p) => p.gaps),
  };
}
