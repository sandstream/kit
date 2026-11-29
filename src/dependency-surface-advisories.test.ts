import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DepGraph, GraphNode } from "./dependency-surface.js";
import {
  advisoriesPerDirect,
  defaultAdvisoryDeps,
  loadAdvisories,
  type AdvisoryDeps,
} from "./dependency-surface-advisories.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PKGS = [
  { name: "lodash", version: "4.17.20" },
  { name: "zod", version: "4.1.0" },
  { name: "clean", version: "1.0.0" },
];

const KNOWN: Record<string, { id: string }[]> = {
  lodash: [{ id: "GHSA-aaaa-bbbb-cccc" }, { id: "GHSA-dddd-eeee-ffff" }],
  zod: [{ id: "GHSA-gggg-hhhh-iiii" }],
};

/** What OSV would say: an answer per query, in order. */
function answer(body: string): string {
  const { queries } = JSON.parse(body) as { queries: { package: { name: string } }[] };
  return JSON.stringify({
    results: queries.map((q) => (KNOWN[q.package.name] ? { vulns: KNOWN[q.package.name] } : {})),
  });
}

function fakeDeps(over: Partial<AdvisoryDeps> = {}): AdvisoryDeps & {
  posts: { url: string; body: string }[];
  cache: { raw: string | null };
  clock: { now: number };
} {
  const posts: { url: string; body: string }[] = [];
  const cache = { raw: null as string | null };
  const clock = { now: Date.parse("2026-11-20T12:00:00Z") };
  return {
    posts,
    cache,
    clock,
    offline: false,
    now: () => clock.now,
    post: async (url, body) => {
      posts.push({ url, body });
      return answer(body);
    },
    readCache: () => cache.raw,
    writeCache: (raw) => {
      cache.raw = raw;
    },
    ...over,
  };
}

describe("loadAdvisories", () => {
  it("asks OSV once for all packages and maps each answer to its package", async () => {
    const deps = fakeDeps();
    const got = await loadAdvisories(PKGS, deps);
    assert.equal(deps.posts.length, 1);
    assert.match(deps.posts[0].url, /api\.osv\.dev\/v1\/querybatch$/);
    const sent = JSON.parse(deps.posts[0].body) as { queries: unknown[] };
    assert.equal(sent.queries.length, 3);
    assert.deepEqual(sent.queries[0], {
      package: { name: "lodash", ecosystem: "npm" },
      version: "4.17.20",
    });
    assert.deepEqual(got.found.get("lodash@4.17.20"), [
      "GHSA-aaaa-bbbb-cccc",
      "GHSA-dddd-eeee-ffff",
    ]);
    assert.equal(got.found.has("clean@1.0.0"), false);
    assert.equal(got.checked, true);
  });

  it("splits a long list into batches of at most 1000", async () => {
    const deps = fakeDeps({
      post: async (_u, body) => {
        const n = (JSON.parse(body) as { queries: unknown[] }).queries.length;
        return JSON.stringify({ results: Array.from({ length: n }, () => ({})) });
      },
    });
    const many = Array.from({ length: 2300 }, (_, i) => ({ name: `p${i}`, version: "1.0.0" }));
    const got = await loadAdvisories(many, deps);
    assert.equal(got.checked, true);
  });

  it("answers from the cache for 24 hours and asks again after that", async () => {
    const deps = fakeDeps();
    await loadAdvisories(PKGS, deps);
    await loadAdvisories(PKGS, deps);
    assert.equal(deps.posts.length, 1, "second run used the cache");
    deps.clock.now += 25 * 3_600_000;
    await loadAdvisories(PKGS, deps);
    assert.equal(deps.posts.length, 2, "stale cache is asked again");
  });

  it("asks only for the packages the cache does not hold", async () => {
    const deps = fakeDeps();
    await loadAdvisories(PKGS.slice(0, 2), deps);
    await loadAdvisories(PKGS, deps);
    const sent = JSON.parse(deps.posts[1].body) as { queries: { package: { name: string } }[] };
    assert.deepEqual(
      sent.queries.map((q) => q.package.name),
      ["clean"],
    );
  });
});

describe("loadAdvisories when it cannot ask", () => {
  it("makes no request in an air gap, and reads the cache it has", async () => {
    const online = fakeDeps();
    await loadAdvisories(PKGS, online);
    const off = fakeDeps({ offline: true, readCache: () => online.cache.raw });
    const got = await loadAdvisories(PKGS, off);
    assert.equal(off.posts.length, 0);
    assert.equal(got.found.get("zod@4.1.0")?.length, 1);
    assert.equal(got.checked, true);
  });

  it("says it did not check when it is offline and the cache is empty", async () => {
    const off = fakeDeps({ offline: true });
    const got = await loadAdvisories(PKGS, off);
    assert.equal(got.checked, false);
    assert.match(got.note ?? "", /air gap|offline/i);
  });

  it("says it did not check when the request fails, and keeps what the cache held", async () => {
    const deps = fakeDeps();
    await loadAdvisories(PKGS.slice(0, 1), deps);
    deps.post = async () => {
      throw new Error("HTTP 503");
    };
    const got = await loadAdvisories(PKGS, deps);
    assert.equal(got.checked, false);
    assert.match(got.note ?? "", /503/);
    assert.equal(got.found.get("lodash@4.17.20")?.length, 2);
  });

  it("refuses an answer that is not the shape OSV documents", async () => {
    const deps = fakeDeps({ post: async () => '{"results": "no"}' });
    const got = await loadAdvisories(PKGS, deps);
    assert.equal(got.checked, false);
    const short = fakeDeps({ post: async () => JSON.stringify({ results: [{}] }) });
    assert.equal((await loadAdvisories(PKGS, short)).checked, false, "fewer answers than asked");
  });

  it("drops advisory ids that are not plain identifiers, and ignores a corrupt cache", async () => {
    const deps = fakeDeps({
      post: async () =>
        JSON.stringify({
          results: [{ vulns: [{ id: "GHSA-ok-1" }, { id: "bad id\n<script>" }] }, {}, {}],
        }),
      readCache: () => "{ not json",
    });
    const got = await loadAdvisories(PKGS, deps);
    assert.deepEqual(got.found.get("lodash@4.17.20"), ["GHSA-ok-1"]);
  });

  it("does nothing for an empty list", async () => {
    const deps = fakeDeps();
    const got = await loadAdvisories([], deps);
    assert.equal(deps.posts.length, 0);
    assert.equal(got.checked, true);
  });
});

function withBatchPages(...pages: (unknown[] | Error)[]): ReturnType<typeof fakeDeps> {
  const deps = fakeDeps();
  deps.post = async (url, body) => {
    const page = pages[deps.posts.length];
    deps.posts.push({ url, body });
    assert.ok(page, "unexpected OSV continuation");
    if (page instanceof Error) throw page;
    return JSON.stringify({ results: page });
  };
  return deps;
}

function lodashContinuation(token: string) {
  return {
    queries: [
      {
        package: { name: "lodash", ecosystem: "npm" },
        version: "4.17.20",
        page_token: token,
      },
    ],
  };
}

it("marks malformed OSV rows incomplete without losing a valid sibling", async () => {
  const deps = withBatchPages([null, { vulns: "invalid" }, { vulns: [{ id: "GHSA-sibling" }] }]);
  const result = await loadAdvisories(PKGS, deps);

  assert.deepEqual(result.found, new Map([["clean@1.0.0", ["GHSA-sibling"]]]));
  assert.equal(result.checked, false);
  assert.ok(result.note);
  const saved = JSON.parse(deps.cache.raw ?? "null");
  assert.equal(saved?.v, 2);
  assert.equal(saved.entries["clean@1.0.0"].complete, true);
  assert.equal(saved.entries["lodash@4.17.20"], undefined);
  assert.equal(saved.entries["zod@4.1.0"], undefined);
});

it("follows OSV pagination for only the pending package and preserves both pages", async () => {
  const deps = withBatchPages(
    [{ vulns: [{ id: "GHSA-first" }], next_page_token: "next+page/=" }, {}, {}],
    [{ vulns: [{ id: "GHSA-first" }, { id: "GHSA-second" }] }],
  );
  const result = await loadAdvisories(PKGS, deps);

  assert.equal(deps.posts.length, 2);
  assert.equal(deps.posts[1].url, deps.posts[0].url);
  assert.deepEqual(JSON.parse(deps.posts[1].body), lodashContinuation("next+page/="));
  assert.equal(result.checked, true);
  assert.deepEqual(result.found.get("lodash@4.17.20"), ["GHSA-first", "GHSA-second"]);
});

it("keeps confirmed IDs incomplete and persists them when a continuation fails", async () => {
  const deps = withBatchPages(
    [{ vulns: [{ id: "GHSA-first" }], next_page_token: "second" }, { vulns: KNOWN.zod }, {}],
    new Error("HTTP 503 on continuation"),
  );
  const result = await loadAdvisories(PKGS, deps);

  assert.equal(result.checked, false);
  assert.equal(deps.posts.length, 2);
  assert.deepEqual(JSON.parse(deps.posts[1].body), lodashContinuation("second"));
  assert.deepEqual(result.found.get("lodash@4.17.20"), ["GHSA-first"]);
  assert.deepEqual(result.found.get("zod@4.1.0"), ["GHSA-gggg-hhhh-iiii"]);
  const saved = JSON.parse(deps.cache.raw ?? "null");
  assert.equal(saved?.v, 2);
  const fetchedAt = new Date(deps.clock.now).toISOString();
  assert.deepEqual(saved.entries["lodash@4.17.20"], {
    ids: ["GHSA-first"],
    fetchedAt,
    complete: false,
  });
  assert.equal(saved.entries["zod@4.1.0"].complete, true);
  assert.equal(saved.entries["clean@1.0.0"].complete, true);

  const offline = fakeDeps({ offline: true, readCache: () => deps.cache.raw });
  const replay = await loadAdvisories(PKGS, offline);
  assert.equal(replay.checked, false);
  assert.deepEqual(replay.found, result.found);
  assert.equal(offline.posts.length, 0);
});

it("stops on a repeated OSV continuation token and keeps confirmed advisory IDs", async () => {
  const deps = withBatchPages(
    [{ vulns: [{ id: "GHSA-first" }], next_page_token: "repeats" }],
    [{ vulns: [{ id: "GHSA-second" }], next_page_token: "repeats" }],
  );
  const result = await loadAdvisories(PKGS.slice(0, 1), deps);

  assert.equal(result.checked, false);
  assert.equal(deps.posts.length, 2);
  assert.deepEqual(JSON.parse(deps.posts[1].body), lodashContinuation("repeats"));
  assert.deepEqual(result.found.get("lodash@4.17.20"), ["GHSA-first", "GHSA-second"]);
});

it("treats all v1 cache records as incomplete and retains valid old positive IDs", async () => {
  const deps = fakeDeps({ offline: true });
  const fetchedAt = new Date(deps.clock.now).toISOString();
  deps.cache.raw = JSON.stringify({
    v: 1,
    entries: {
      "lodash@4.17.20": { ids: ["GHSA-legacy-positive"], fetchedAt },
      "zod@4.1.0": { ids: [], fetchedAt },
      "clean@1.0.0": { ids: [], fetchedAt },
    },
  });

  const result = await loadAdvisories(PKGS, deps);
  assert.equal(result.checked, false);
  assert.deepEqual(result.found, new Map([["lodash@4.17.20", ["GHSA-legacy-positive"]]]));
  assert.equal(deps.posts.length, 0);
});

it("retains findings when an older parallel lookup finishes after a newer partial lookup", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-osv-cache-order-"));
  const { KIT_ADVISORY_CACHE, KIT_READ_ONLY } = process.env;
  t.after(() => {
    if (KIT_ADVISORY_CACHE === undefined) delete process.env.KIT_ADVISORY_CACHE;
    else process.env.KIT_ADVISORY_CACHE = KIT_ADVISORY_CACHE;
    if (KIT_READ_ONLY === undefined) delete process.env.KIT_READ_ONLY;
    else process.env.KIT_READ_ONLY = KIT_READ_ONLY;
    rmTemp(root);
  });
  process.env.KIT_ADVISORY_CACHE = join(root, "cache.json");
  process.env.KIT_READ_ONLY = "0";
  const packageUnderTest = PKGS.slice(0, 1);
  const baseTime = Date.now() - 500;
  let resolveOlder!: (value: string) => void;
  const held = new Promise<string>((resolve) => {
    resolveOlder = resolve;
  });
  const older = loadAdvisories(packageUnderTest, {
    ...defaultAdvisoryDeps(false),
    now: () => baseTime,
    post: () => held,
  });
  const newer = await loadAdvisories(packageUnderTest, {
    ...defaultAdvisoryDeps(false),
    now: () => baseTime + 10,
    post: async () =>
      JSON.stringify({ results: [{ vulns: [{ id: "GHSA-new" }], next_page_token: "" }] }),
  });
  resolveOlder(JSON.stringify({ results: [{ vulns: [{ id: "GHSA-old" }] }] }));
  assert.equal(newer.checked, false);
  assert.equal((await older).checked, true);

  const replay = await loadAdvisories(packageUnderTest, defaultAdvisoryDeps(true));
  assert.equal(replay.checked, false);
  assert.deepEqual(replay.found.get("lodash@4.17.20"), ["GHSA-new", "GHSA-old"]);
});

it("ignores corrupt v2 records rather than reading them as empty complete results", async () => {
  const deps = fakeDeps({ offline: true });
  const fetchedAt = new Date(deps.clock.now).toISOString();
  deps.cache.raw = JSON.stringify({
    v: 2,
    entries: {
      "lodash@4.17.20": { ids: "invalid", fetchedAt, complete: true },
      "zod@4.1.0": { ids: ["GHSA-corrupt"], fetchedAt, complete: "true" },
      "clean@1.0.0": { ids: ["GHSA-valid-sibling"], fetchedAt, complete: true },
    },
  });

  const result = await loadAdvisories(PKGS, deps);
  assert.equal(result.checked, false);
  assert.deepEqual(result.found, new Map([["clean@1.0.0", ["GHSA-valid-sibling"]]]));
  assert.equal(deps.posts.length, 0);
});

function node(id: string, deps: string[] = [], dev = false): GraphNode {
  const at = id.lastIndexOf("@");
  return {
    id,
    name: id.slice(0, at),
    version: id.slice(at + 1),
    dev,
    deps,
    bins: [],
    hasInstallScript: false,
    platformOnly: false,
  };
}

describe("advisoriesPerDirect", () => {
  const graph: DepGraph = {
    nodes: new Map(
      [
        node("big@1.0.0", ["mid@1.0.0", "shared@1.0.0"]),
        node("mid@1.0.0", ["leaf@1.0.0"]),
        node("leaf@1.0.0"),
        node("shared@1.0.0"),
        node("tool@1.0.0", ["shared@1.0.0"], true),
      ].map((n) => [n.id, n]),
    ),
    direct: new Map([
      ["big", "big@1.0.0"],
      ["tool", "tool@1.0.0"],
    ]),
    cannotSee: [],
  };
  const found = new Map([
    ["leaf@1.0.0", ["A-1", "A-2"]],
    ["shared@1.0.0", ["A-3"]],
    ["tool@1.0.0", ["A-4"]],
  ]);

  it("counts each distinct advisory in a direct dependency's closure, itself included", () => {
    const rows = advisoriesPerDirect(graph, found);
    const big = rows.find((r) => r.name === "big");
    assert.deepEqual(big?.ids.sort(), ["A-1", "A-2", "A-3"]);
    assert.equal(big?.dev, false);
    const tool = rows.find((r) => r.name === "tool");
    assert.deepEqual(tool?.ids.sort(), ["A-3", "A-4"]);
    assert.equal(tool?.dev, true);
  });

  it("lists the dependencies with the most advisories first and leaves out clean ones", () => {
    const rows = advisoriesPerDirect(graph, new Map([["leaf@1.0.0", ["A-1"]]]));
    assert.deepEqual(
      rows.map((r) => r.name),
      ["big"],
    );
    assert.deepEqual(
      advisoriesPerDirect(graph, found).map((r) => r.name),
      ["big", "tool"],
    );
  });

  it("counts a shared advisory once for the whole project", () => {
    const rows = advisoriesPerDirect(graph, found);
    assert.equal(new Set(rows.flatMap((r) => r.ids)).size, 4);
  });
});
