import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { it, type TestContext } from "node:test";
import {
  createNpmLatestFetcher,
  lookupUpstream,
  type UpstreamFetcher,
} from "./upstream-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const npmName = "fixture-package";
const service = { npm: [npmName], github: [] };
const cacheName = "upstream-cache.json";
const registry = "https://registry.example.invalid/packages";
const allowed = { allowed: true } as const;

async function cacheFixture(t: TestContext): Promise<string> {
  const dir = await fs.mkdtemp(join(tmpdir(), "kit-npm-evidence-cache-"));
  t.after(() => rmTemp(dir));
  return dir;
}

function packument(version: string, status = 200): Response {
  const data = JSON.stringify({ "dist-tags": { latest: version } });
  return new Response(data, {
    status,
    headers: status === 206 ? { "Content-Range": `bytes 0-${data.length - 1}/999` } : {},
  });
}

function fetcher(npmLatest: UpstreamFetcher["npmLatest"]): UpstreamFetcher {
  const unexpected = async (): Promise<never> => {
    throw new Error("Unexpected GitHub fetch");
  };
  return { npmLatest, githubReleases: unexpected, githubTags: unexpected, githubFile: unexpected };
}

function source(base: string, fetchFn: typeof fetch): UpstreamFetcher {
  return fetcher(createNpmLatestFetcher({ registry: base, fetchFn }));
}

it("does not trust a legacy npm cache entry and still serves v1 GitHub evidence", async (t) => {
  const cacheDir = await cacheFixture(t);
  const path = join(cacheDir, cacheName);
  const prior = JSON.stringify({
    version: 1,
    entries: {
      [`npm:${npmName}`]: { at: 1000, latest: "9.0.0" },
      "gh:nodejs/node:7": { at: 1000, releases: [] },
      "tags:python/cpython": { at: 1000, tags: ["v3.14.0"] },
      "file:nodejs/Release:schedule.json": { at: 1000, text: "{}" },
    },
  });
  await fs.writeFile(path, prior);
  let requests = 0;
  const report = await lookupUpstream(
    {
      ...service,
      github: ["nodejs/node"],
      githubTags: ["python/cpython"],
      githubFiles: [{ repo: "nodejs/Release", path: "schedule.json" }],
      releaseWindow: 7,
    },
    {
      cacheDir,
      cacheOnly: true,
      now: () => 1001,
      fetcher: source(registry, async () => {
        requests++;
        return packument("2.0.0");
      }),
    },
  );
  assert.equal(requests, 0);
  assert.equal(report.status, "ok");
  assert.equal(report.npm[0].ok, false);
  assert.deepEqual(report.github, [{ name: "nodejs/node", ok: true, releases: [] }]);
  assert.deepEqual(report.tags, [{ name: "python/cpython", ok: true, tags: ["v3.14.0"] }]);
  assert.deepEqual(report.files, [{ name: "nodejs/Release:schedule.json", ok: true, text: "{}" }]);
  assert.equal(await fs.readFile(path, "utf8"), prior);
});

it("binds verified npm cache hits to the full registry base path", async (t) => {
  const cacheDir = await cacheFixture(t);
  const options = { cacheDir, posture: allowed, now: () => 1000 };
  let requests = 0;
  const first = source(registry + "/one/", async () => {
    requests++;
    return packument("1.0.0");
  });
  const second = source(registry + "/two/", async () => {
    requests++;
    return packument("2.0.0");
  });
  const initial = await lookupUpstream(service, { ...options, fetcher: first });
  assert.deepEqual(initial.npm, [{ name: npmName, ok: true, latest: "1.0.0" }]);
  const miss = await lookupUpstream(service, { ...options, fetcher: second, cacheOnly: true });
  assert.equal(miss.status, "unknown");
  assert.equal(miss.npm[0].ok, false);
  const other = await lookupUpstream(service, { ...options, fetcher: second });
  assert.deepEqual(other.npm, [{ name: npmName, ok: true, latest: "2.0.0" }]);
  const cache = await lookupUpstream(service, { ...options, fetcher: first, cacheOnly: true });
  assert.deepEqual(cache.npm, initial.npm);
  assert.equal(requests, 2);
  assert.doesNotMatch(await fs.readFile(join(cacheDir, cacheName), "utf8"), /registry\.example/);
});

it("keeps injected npm results separate from the HTTP-verified cache", async (t) => {
  const cacheDir = await cacheFixture(t);
  const options = { cacheDir, posture: allowed, now: () => 1000 };
  const injected = fetcher(async () => "9.0.0");
  await lookupUpstream(service, { ...options, fetcher: injected });
  const unverified = await lookupUpstream(service, { ...options, cacheOnly: true });
  assert.equal(unverified.status, "unknown");
  assert.equal(unverified.npm[0].ok, false);
  const cached = await lookupUpstream(service, { ...options, fetcher: injected, cacheOnly: true });
  assert.deepEqual(cached.npm, [{ name: npmName, ok: true, latest: "9.0.0" }]);
});

it("preserves the prior cache bytes when an expired entry receives a partial response", async (t) => {
  const cacheDir = await cacheFixture(t);
  const path = join(cacheDir, cacheName);
  let now = 1000;
  let status = 200;
  let version = "1.0.0";
  const deps = {
    cacheDir,
    posture: allowed,
    now: () => now,
    ttlMs: 10,
    fetcher: source(registry, async () => packument(version, status)),
  };
  await lookupUpstream(service, deps);
  const original = await fs.readFile(path);
  now += 11;
  status = 206;
  version = "9.0.0";
  const refresh = await lookupUpstream(service, deps);
  assert.equal(refresh.status, "unknown");
  assert.equal(refresh.npm[0].ok, false);
  assert.deepEqual(await fs.readFile(path), original);
  const miss = await lookupUpstream(service, { ...deps, cacheOnly: true });
  assert.equal(miss.npm[0].ok, false);
  status = 200;
  version = "2.0.0";
  const next = await lookupUpstream(service, deps);
  assert.deepEqual(next.npm, [{ name: npmName, ok: true, latest: version }]);
  assert.notDeepEqual(await fs.readFile(path), original);
});

it("retains the live cache if replacing a staged refresh fails", async (t) => {
  const cacheDir = await cacheFixture(t);
  const path = join(cacheDir, cacheName);
  let now = 1000;
  let version = "1.0.0";
  const deps = {
    cacheDir,
    posture: allowed,
    now: () => now,
    ttlMs: 10,
    fetcher: source(registry, async () => packument(version)),
  };
  await lookupUpstream(service, deps);
  const original = await fs.readFile(path);
  now += 11;
  version = "2.0.0";
  const rename = fs.rename;
  let attempted = false;
  const mock = t.mock.method(fs, "rename", async (...args: Parameters<typeof rename>) => {
    if (typeof args[1] === "string" && relative(path, args[1]) === "") {
      attempted = true;
      throw Object.assign(new Error("Fixture rename denied"), { code: "EPERM" });
    }
    return rename(...args);
  });
  syncBuiltinESMExports();
  try {
    const current = await lookupUpstream(service, deps);
    assert.deepEqual(current.npm, [{ name: npmName, ok: true, latest: version }]);
    assert.equal(attempted, true);
  } finally {
    mock.mock.restore();
    syncBuiltinESMExports();
  }
  assert.deepEqual(await fs.readFile(path), original);
  assert.deepEqual(await fs.readdir(cacheDir), [cacheName]);
});
