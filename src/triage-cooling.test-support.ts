/** Fixtures for triage-cooling.test.ts: a local registry and OSV, and the report triage.py would print. */

import { before, after, beforeEach } from "node:test";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import {
  applyCooling,
  defaultCoolingDeps,
  type CoolingDeps,
  type OsvVuln,
} from "./triage-cooling.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** Kept out of the template string that uses it: a comment opener in a template misleads the complexity scanner. */
const LOCALHOST = "http://127.0.0.1";

export const iso = (daysAgo: number): string =>
  new Date(Date.now() - daysAgo * 86_400_000).toISOString();

export function tree(spec: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-cooling-"));
  for (const [rel, content] of Object.entries(spec)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

export const lock = (version: string) =>
  JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/fixture": { version } } });

/** An OSV record: an advisory that affects versions below `fixed`. */
export const vuln = (id: string, fixed?: string): OsvVuln => ({
  id,
  affected: [
    {
      package: { name: "fixture" },
      ranges: [
        {
          type: "SEMVER",
          events: [{ introduced: "0" }, ...(fixed ? [{ fixed }] : [])],
        },
      ],
    },
  ],
});

/** triage.py's report for a version, as runTriage hands it to applyCooling. */
export const report = (version: string) =>
  [
    "Triage: npm fixture",
    "--------------------------------------------------",
    `  . triaged ${version}, 3 versions, 2 maintainer(s)`,
    "",
    "Health score: 100/100",
    "Critical issues: 0",
    "Warnings: 0",
    "Probes declared unavailable: 0",
    "TRIAGE PASSED",
    "",
  ].join("\n");

/** An npm advisory as the registry's bulk endpoint lists it (the source `npm audit` reads). */
export const npmAdvisory = (ghsa: string, vulnerable: string) => ({
  id: 1,
  url: `https://github.com/advisories/${ghsa}`,
  severity: "high",
  vulnerable_versions: vulnerable,
});

const BULK = "/-/npm/v1/security/advisories/bulk";

/** The bulk answer: the advisories listed for the package, as the registry gives them for any version asked. */
function bulkAnswer(raw: string, bulk: Map<string, unknown[]>): Record<string, unknown[]> {
  const asked = Object.keys(JSON.parse(raw) as Record<string, string[]>);
  return Object.fromEntries(asked.filter((n) => bulk.has(n)).map((n) => [n, bulk.get(n) ?? []]));
}

interface Fixtures {
  registry: Map<string, unknown>;
  osv: Map<string, OsvVuln[]>;
  bulk: Map<string, unknown[]>;
  state: { down: boolean; calls: number; bulkDown: boolean; bulkCalls: number };
}

/** Read a POST body, then answer with the JSON `reply` returns, or 503 for DOWN. */
function answerPost(req: IncomingMessage, res: ServerResponse, reply: (raw: string) => unknown) {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const body = reply(raw);
    if (body === DOWN) return void res.writeHead(503).end("down");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  });
}

const DOWN = Symbol("down");

/** The fixture server: OSV's query, the registry's bulk advisories, and packuments by path. */
function serve(req: IncomingMessage, res: ServerResponse, f: Fixtures): void {
  if (req.method === "POST" && req.url === "/v1/query") {
    f.state.calls++;
    return answerPost(req, res, (raw) => {
      if (f.state.down) return DOWN;
      const q = JSON.parse(raw) as { package: { name: string }; version: string };
      const vulns = f.osv.get(`${q.package.name}@${q.version}`) ?? [];
      return vulns.length ? { vulns } : {};
    });
  }
  if (req.method === "POST" && req.url === BULK) {
    f.state.bulkCalls++;
    return answerPost(req, res, (raw) => (f.state.bulkDown ? DOWN : bulkAnswer(raw, f.bulk)));
  }
  const body = f.registry.get(req.url ?? "");
  res.writeHead(body === undefined ? 404 : 200, { "content-type": "application/json" });
  res.end(JSON.stringify(body ?? {}));
}

/** A local registry and OSV, started once for the calling describe block and reset before each test. */
export function localServices() {
  let server: Server;
  let base = "";
  const registry = new Map<string, unknown>();
  /** OSV answers by name@version. */
  const osv = new Map<string, OsvVuln[]>();
  /** The registry's bulk advisories by package name. */
  const bulk = new Map<string, unknown[]>();
  const state = { down: false, calls: 0, bulkDown: false, bulkCalls: 0 };
  const dirs: string[] = [];

  before(async () => {
    server = createServer((req, res) => serve(req, res, { registry, osv, bulk, state }));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const addr = server.address();
    if (addr === null || typeof addr === "string") throw new Error("no fixture port");
    base = `${LOCALHOST}:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((r) => server.close(() => r()));
    for (const d of dirs) rmTemp(d);
  });

  beforeEach(() => {
    registry.clear();
    osv.clear();
    bulk.clear();
    Object.assign(state, { down: false, calls: 0, bulkDown: false, bulkCalls: 0 });
  });

  /** The packument: published maps a version to the days ago it was published. */
  const publish = (published: Record<string, number>, latest: string) =>
    registry.set("/fixture", {
      "dist-tags": { latest },
      versions: Object.fromEntries(Object.keys(published).map((v) => [v, { version: v }])),
      time: Object.fromEntries(Object.entries(published).map(([v, d]) => [v, iso(d)])),
    });

  const project = (files: Record<string, string>): string => {
    const dir = tree(files);
    dirs.push(dir);
    return dir;
  };

  const run = (cwd: string, version: string, env: Record<string, string> = {}, airGap = false) => {
    const deps: CoolingDeps = {
      ...defaultCoolingDeps,
      env: { KIT_NPM_REGISTRY: base, KIT_OSV_API: base, ...env },
      airGap: async () => ({ enabled: airGap, mirrors: {} }),
      // No global install and no Python: only the fixture project's own files are read.
      locator: {
        platform: process.platform,
        execPath: join(tmpdir(), "kit-cooling-no-node", "bin", "node"),
        home: join(tmpdir(), "kit-cooling-no-home"),
        sitePackages: async () => [],
      },
    };
    return applyCooling(cwd, "npm", "fixture", { passed: true, output: report(version) }, deps);
  };
  return { registry, osv, bulk, state, publish, project, run, url: () => base };
}
