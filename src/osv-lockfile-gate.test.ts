import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";
import {
  judgeFindings,
  lockfilePackages,
  rateOsvRecord,
  runOsvLockfileGate,
  type GateDeps,
} from "./osv-lockfile-gate.js";

const ROOT = join("fixture", "repo");

function lock(packages: Record<string, string>): string {
  const entries: Record<string, { version: string }> = {};
  for (const [name, version] of Object.entries(packages)) {
    entries[`node_modules/${name}`] = { version };
  }
  return JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...entries } });
}

interface Fake {
  files?: Record<string, string>;
  dirs?: Record<string, string[]>;
  /** `name@version` to advisory ids OSV returns. */
  advisories?: Record<string, string[]>;
  /** Advisory id to the record OSV serves. */
  records?: Record<string, unknown>;
  postFails?: boolean;
}

function fakeDeps(fake: Fake): GateDeps & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    readText: (path) => fake.files?.[path] ?? null,
    listDir: (path) => fake.dirs?.[path] ?? [],
    now: () => new Date("2026-12-13T00:00:00Z"),
    advisories: {
      offline: false,
      now: () => Date.parse("2026-12-13T00:00:00Z"),
      readCache: () => null,
      writeCache: () => undefined,
      post: async (_url, body) => {
        if (fake.postFails) throw new Error("HTTP 503");
        const { queries } = JSON.parse(body) as {
          queries: { package: { name: string }; version: string }[];
        };
        const results = queries.map((q) => ({
          vulns: (fake.advisories?.[`${q.package.name}@${q.version}`] ?? []).map((id) => ({ id })),
        }));
        return JSON.stringify({ results });
      },
    },
    getJson: async (url) => {
      const id = decodeURIComponent(url.slice(url.lastIndexOf("/") + 1));
      asked.push(id);
      if (!(id in (fake.records ?? {}))) throw new Error("HTTP 404");
      return fake.records?.[id];
    },
  };
}

const ghsa = (severity?: string, aliases: string[] = []) => ({
  aliases,
  ...(severity && { database_specific: { severity } }),
});

describe("rateOsvRecord", () => {
  it("reads the GHSA label, top level or on an affected package", () => {
    assert.equal(rateOsvRecord("GHSA-aaaa-bbbb-cccc", ghsa("HIGH")).level, "high");
    assert.equal(rateOsvRecord("GHSA-aaaa-bbbb-cccc", ghsa("MODERATE")).level, "medium");
    const nested = { affected: [{ database_specific: { severity: "CRITICAL" } }] };
    assert.equal(rateOsvRecord("GHSA-aaaa-bbbb-cccc", nested).level, "critical");
  });

  it("rates a MAL- record critical whatever it says, and an unrated record high", () => {
    assert.equal(rateOsvRecord("MAL-2026-1", ghsa("LOW")).level, "critical");
    const unrated = rateOsvRecord("GHSA-aaaa-bbbb-cccc", {});
    assert.deepEqual([unrated.level, unrated.rated], ["high", false]);
    assert.equal(rateOsvRecord("GHSA-aaaa-bbbb-cccc", { withdrawn: "2026-01-01" }).withdrawn, true);
  });
});

describe("judgeFindings", () => {
  const now = new Date("2026-12-13T00:00:00Z");
  const finding = (id: string, severity: string, aliases: string[] = []) => ({
    lockfile: "package-lock.json",
    pkg: "pkg-a@1.0.0",
    record: rateOsvRecord(id, ghsa(severity, aliases)),
  });
  const exception = (advisory: string, expires = "2026-12-31") => ({
    advisory,
    reason: "no patched version yet",
    expires,
  });

  it("lets an active exception cover a GHSA by id or alias, never a MAL- record", () => {
    const byAlias = finding("CVE-2026-0001", "HIGH", ["GHSA-aaaa-bbbb-cccc"]);
    const mal = finding("MAL-2026-1", "LOW", ["GHSA-aaaa-bbbb-cccc"]);
    const { failing, excused } = judgeFindings(
      [byAlias, mal],
      [exception("GHSA-aaaa-bbbb-cccc")],
      now,
    );
    assert.deepEqual(
      excused.map((f) => f.record.id),
      ["CVE-2026-0001"],
    );
    assert.deepEqual(
      failing.map((f) => f.record.id),
      ["MAL-2026-1"],
    );
  });

  it("ignores an ended exception and anything below high", () => {
    const high = finding("GHSA-aaaa-bbbb-cccc", "HIGH");
    const low = finding("GHSA-dddd-eeee-ffff", "LOW");
    const ended = [exception("GHSA-aaaa-bbbb-cccc", "2026-12-01")];
    const { failing, excused } = judgeFindings([high, low], ended, now);
    assert.deepEqual(
      failing.map((f) => f.record.id),
      ["GHSA-aaaa-bbbb-cccc"],
    );
    assert.deepEqual(excused, []);
  });
});

describe("lockfilePackages", () => {
  it("lists installed third-party packages and refuses what it cannot read", () => {
    assert.deepEqual(lockfilePackages(lock({ "pkg-a": "1.0.0" })), [
      { name: "pkg-a", version: "1.0.0" },
    ]);
    assert.equal(lockfilePackages(null), "not found");
    assert.equal(lockfilePackages("{"), "not valid JSON");
    assert.match(lockfilePackages(JSON.stringify({ lockfileVersion: 1 })) as string, /version 2/);
  });
});

describe("runOsvLockfileGate", () => {
  const root = (name: string) => join(ROOT, name);

  it("passes a lockfile whose only advisory is low", async () => {
    const deps = fakeDeps({
      files: { [root("package-lock.json")]: lock({ "pkg-a": "1.0.0" }) },
      advisories: { "pkg-a@1.0.0": ["GHSA-aaaa-bbbb-cccc"] },
      records: { "GHSA-aaaa-bbbb-cccc": ghsa("LOW") },
    });
    const result = await runOsvLockfileGate(ROOT, deps);
    assert.equal(result.code, 0, result.lines.join("\n"));
    assert.match(result.lines[0], /1 package version\(s\) checked, 1 advisory record/);
  });

  it("fails on a MAL- record in a nested packages/ lockfile", async () => {
    const nested = join("packages", "plugin-a", "package-lock.json");
    const deps = fakeDeps({
      files: {
        [root("package-lock.json")]: lock({ "pkg-a": "1.0.0" }),
        [root(nested)]: lock({ "pkg-b": "2.0.0" }),
      },
      dirs: { [root("packages")]: ["plugin-a", "plugin-without-lock"] },
      advisories: { "pkg-b@2.0.0": ["MAL-2026-1"] },
      records: { "MAL-2026-1": {} },
    });
    const result = await runOsvLockfileGate(ROOT, deps);
    assert.equal(result.code, 1);
    assert.ok(result.lines.includes(`FAIL: ${nested}: pkg-b@2.0.0 MAL-2026-1 (critical)`));
  });

  it("honours audit-exceptions.json for a high GHSA", async () => {
    const exceptions = [
      { advisory: "GHSA-aaaa-bbbb-cccc", reason: "no patched version yet", expires: "2026-12-31" },
    ];
    const deps = fakeDeps({
      files: {
        [root("package-lock.json")]: lock({ "pkg-a": "1.0.0" }),
        [root("audit-exceptions.json")]: JSON.stringify(exceptions),
      },
      advisories: { "pkg-a@1.0.0": ["GHSA-aaaa-bbbb-cccc"] },
      records: { "GHSA-aaaa-bbbb-cccc": ghsa("HIGH") },
    });
    const result = await runOsvLockfileGate(ROOT, deps);
    assert.equal(result.code, 0, result.lines.join("\n"));
    assert.ok(result.lines.some((l) => l.startsWith("excepted: package-lock.json: pkg-a@1.0.0")));
  });

  it("fails closed when OSV cannot answer, a record cannot be read or the lockfile is missing", async () => {
    const down = fakeDeps({
      files: { [root("package-lock.json")]: lock({ "pkg-a": "1.0.0" }) },
      postFails: true,
    });
    const offline = await runOsvLockfileGate(ROOT, down);
    assert.equal(offline.code, 1);
    assert.ok(offline.lines.some((l) => /NOT CHECKED: OSV lookup failed/.test(l)));

    const unreadable = fakeDeps({
      files: { [root("package-lock.json")]: lock({ "pkg-a": "1.0.0" }) },
      advisories: { "pkg-a@1.0.0": ["GHSA-aaaa-bbbb-cccc"] },
    });
    const missingRecord = await runOsvLockfileGate(ROOT, unreadable);
    assert.equal(missingRecord.code, 1);
    assert.ok(
      missingRecord.lines.includes("NOT CHECKED: GHSA-aaaa-bbbb-cccc could not be fetched"),
    );

    const none = await runOsvLockfileGate(ROOT, fakeDeps({}));
    assert.equal(none.code, 1);
    assert.ok(none.lines.includes("NOT CHECKED: package-lock.json: not found"));
  });
});
