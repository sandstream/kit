import { subscribe } from "node:diagnostics_channel";
import { realpathSync, writeSync } from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join } from "node:path";
import { scannerRecord } from "./check-scanner-evidence.js";
import {
  npmAuditIdentity,
  npmAuditInventoryDigest,
  npmAuditJsonDigest,
  npmAuditVersion,
  type NpmAuditIdentity,
} from "./npm-audit-identity.js";

const BULK_PATH = "/-/npm/v1/security/advisories/bulk";
type ReportNode = {
  isRoot: boolean;
  location: string;
  packageName: string;
  version: string;
  isLink?: boolean;
  linksIn?: Set<ReportNode>;
};
type ReportRuntime = {
  tree: {
    inventory: Map<string, ReportNode>;
    meta: { filename: string; loadedFromDisk: boolean; hiddenLockfile: boolean };
  };
  options: {
    audit: boolean;
    offline: boolean;
    omit: string[];
    registry: string;
    auditRegistry?: string;
    packageLockOnly: boolean;
  };
  filterSet?: Set<ReportNode>;
  report?: unknown;
  error?: unknown;
};
type ResponseEvent = {
  request: { method: string; path: string; protocol: string; getHeader(name: string): unknown };
  response: { statusCode: number };
};
type BulkObservation = { payload?: unknown; endpoint?: string; failed?: boolean };

function trackBulkQuery(): BulkObservation {
  const bulk: BulkObservation = {};
  process.on("log", (level, category, action, data: unknown) => {
    if (level !== "silly" || category !== "audit") return;
    if (action === "bulk request failed") bulk.failed = true;
    if (action !== "bulk request") return;
    if (bulk.payload !== undefined) bulk.failed = true;
    bulk.payload = data;
  });
  subscribe("http.client.response.finish", (message) => {
    const { request, response } = message as ResponseEvent;
    if (request.method !== "POST" || !request.path.includes(BULK_PATH)) return;
    const host = request.getHeader("host");
    if (typeof host !== "string") return;
    try {
      const url = new URL(request.path, `${request.protocol}//${host}`);
      if (!url.pathname.endsWith(BULK_PATH)) return;
      if (response.statusCode >= 300 && response.statusCode < 400) bulk.failed = true;
      if (response.statusCode < 200 || response.statusCode >= 300) return;
      if (bulk.endpoint) bulk.failed = true;
      bulk.endpoint = url.href;
    } catch {
      bulk.failed = true;
    }
  });
  return bulk;
}

function auditPayloadMatches(payload: unknown, identities: readonly NpmAuditIdentity[]): boolean {
  if (!scannerRecord(payload)) return false;
  const expected = new Map<string, Set<string>>();
  for (const [, name, version] of identities) {
    const versions = expected.get(name) ?? new Set<string>();
    versions.add(version);
    expected.set(name, versions);
  }
  if (Object.keys(payload).length !== expected.size) return false;
  for (const [name, versions] of expected) {
    const values: unknown = Object.hasOwn(payload, name) ? payload[name] : undefined;
    if (!Array.isArray(values) || values.length !== versions.size) return false;
    const unique = new Set(values.map(npmAuditVersion));
    if (unique.size !== versions.size || [...versions].some((version) => !unique.has(version)))
      return false;
  }
  return true;
}

function bulkEndpoint({ auditRegistry, registry }: ReportRuntime["options"]): string {
  const base = new URL(auditRegistry ?? registry);
  base.pathname = base.pathname.replace(/\/+$/, "") + BULK_PATH;
  base.username = "";
  base.password = "";
  return base.href;
}

function observeInventory(report: ReportRuntime, npmMajor: number) {
  const all: NpmAuditIdentity[] = [];
  const applicable: NpmAuditIdentity[] = [];
  let filtered = false;
  for (const node of report.tree.inventory.values()) {
    if (node.isRoot) continue;
    const identity = npmAuditIdentity(node.location, node.packageName, node.version);
    if (!identity) return undefined;
    all.push(identity);
    if (npmMajor === 11 && (node.isLink || node.linksIn?.size)) continue;
    applicable.push(identity);
    if (report.filterSet?.size && !report.filterSet.has(node)) filtered = true;
  }
  return { all, applicable, filtered };
}

function completedBulkQuery(
  report: ReportRuntime,
  bulk: BulkObservation,
  applicable: readonly NpmAuditIdentity[],
): boolean {
  return (
    !report.error &&
    scannerRecord(report.report) &&
    !bulk.failed &&
    bulk.endpoint === bulkEndpoint(report.options) &&
    auditPayloadMatches(bulk.payload, applicable)
  );
}

function observeCoverage(report: ReportRuntime, npmMajor: number, bulk: BulkObservation) {
  const { options, tree } = report;
  if (!options.packageLockOnly || !options.audit || !Array.isArray(options.omit)) return undefined;
  if (!tree.meta.loadedFromDisk || tree.meta.hiddenLockfile) return undefined;
  const lock = npmAuditJsonDigest(realpathSync(tree.meta.filename));
  const inventory = observeInventory(report, npmMajor);
  if (!inventory) return { lock, state: "unverified" };
  const result = { lock, inventory: npmAuditInventoryDigest(inventory.all) };
  if (!inventory.applicable.length) return { ...result, state: "complete" };
  if (options.offline === true) return { ...result, state: "offline" };
  if (options.omit.length || inventory.filtered) return { ...result, state: "filtered" };
  return {
    ...result,
    state: completedBulkQuery(report, bulk, inventory.applicable) ? "complete" : "unverified",
  };
}

function observeNpmAudit(nonce: string) {
  if (process.argv[2] !== "audit" || !process.argv[1]) return;
  const entry = realpathSync(process.argv[1]);
  if (basename(entry) !== "npm-cli.js") return;
  const root = dirname(dirname(entry));
  const requireNpm = createRequire(join(root, "lib", "commands", "audit.js"));
  const pkg: unknown = requireNpm(join(root, "package.json"));
  if (!scannerRecord(pkg) || pkg.name !== "npm" || typeof pkg.version !== "string") return;
  const npmMajor = Number(/^([0-9]+)\./.exec(pkg.version)?.[1]);
  if (npmMajor !== 10 && npmMajor !== 11) return;
  const requireArborist = createRequire(requireNpm.resolve("@npmcli/arborist"));
  const Report = requireArborist("./audit-report.js");
  const toJSON = Report.prototype.toJSON as (this: ReportRuntime) => unknown;
  const bulk = trackBulkQuery();
  Report.prototype.toJSON = function (this: ReportRuntime) {
    const json = toJSON.call(this);
    try {
      const observed = observeCoverage(this, npmMajor, bulk);
      if (observed) {
        const data = { ...observed, report: npmAuditJsonDigest(json) };
        writeSync(2, `KIT_NPM_AUDIT_OBSERVATION ${nonce} ${JSON.stringify(data)}\n`);
      }
    } catch {
      // An unavailable observation must leave npm and its report intact.
    }
    return json;
  };
}

const nonce = process.env.KIT_NPM_AUDIT_OBSERVATION;
if (nonce && /^[a-f0-9]{32}$/.test(nonce)) {
  try {
    observeNpmAudit(nonce);
  } catch {
    // Other npm layouts still run with their ordinary output and incomplete evidence.
  }
}
