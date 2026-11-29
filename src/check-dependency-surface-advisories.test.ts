import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  advisoryOptionsFor,
  checkDependencySurface,
  type AdvisoryLookup,
} from "./check-dependency-surface.js";
import { loadAdvisories } from "./dependency-surface-advisories.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NAME = "dependency surface";

function project(files: Record<string, string | object>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-check-advisories-"));
  for (const [rel, body] of Object.entries(files)) {
    const path = join(dir, rel);
    mkdirSync(join(path, ".."), { recursive: true });
    writeFileSync(path, typeof body === "string" ? body : JSON.stringify(body));
  }
  return dir;
}

const lock = () => ({
  lockfileVersion: 3,
  packages: {
    "": {},
    "node_modules/used": { version: "1.0.0" },
    "node_modules/idle": { version: "1.0.0" },
  },
});

const ADV = `${NAME}: advisories`;

const advisoryProject = () =>
  project({
    "package.json": { dependencies: { used: "1.0.0", idle: "1.0.0" } },
    "package-lock.json": lock(),
    "src/a.js": 'import u from "used";\n',
  });

describe("checkDependencySurface advisories", () => {
  it("asks for the lockfile's packages and adds one row naming the dependencies that bring advisories", async () => {
    const d = advisoryProject();
    try {
      const asked: string[] = [];
      const rows = await checkDependencySurface(d, {
        advisories: async (pkgs) => {
          asked.push(...pkgs.map((p) => `${p.name}@${p.version}`));
          return {
            found: new Map([["used@1.0.0", ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"]]]),
            checked: true,
          };
        },
      });
      assert.deepEqual(asked.sort(), ["idle@1.0.0", "used@1.0.0"]);
      const row = rows.find((r) => r.name === ADV);
      assert.ok(row);
      assert.equal(row.status, "pass", "advisory only: never moves the verdict");
      assert.match(row.detail, /2 known advisories/);
      assert.match(row.detail, /used \(2\)/);
      assert.ok(row.suggestion);
      assert.deepEqual(
        row.findingSources,
        ["GHSA-aaaa-bbbb-cccc", "GHSA-dddd-eeee-ffff"].map((pattern) => ({
          package: { ecosystem: "npm", name: "used", version: "1.0.0" },
          evidence: { status: "missing", reported: [{ file: "package-lock.json", pattern }] },
        })),
      );
    } finally {
      rmTemp(d);
    }
  });

  it("adds no row when nothing is known, and none when no lookup is given", async () => {
    const d = advisoryProject();
    try {
      const none = await checkDependencySurface(d, {
        advisories: async () => ({ found: new Map(), checked: true }),
      });
      assert.equal(
        none.some((r) => r.name === ADV),
        false,
      );
      const off = await checkDependencySurface(d);
      assert.equal(
        off.some((r) => r.name === ADV),
        false,
      );
    } finally {
      rmTemp(d);
    }
  });
});

describe("checkDependencySurface advisories that did not finish", () => {
  it("says plainly when the lookup could not finish, so no row reads as clean", async () => {
    const d = advisoryProject();
    try {
      const rows = await checkDependencySurface(d, {
        advisories: async () => ({
          found: new Map(),
          checked: false,
          note: "air gap: 2 package(s) have no cached advisory answer, and nothing is fetched",
        }),
      });
      const row = rows.find((r) => r.name === ADV);
      assert.ok(row);
      assert.equal(row.status, "skip");
      assert.equal(row.evidenceStatus, "unavailable");
      assert.match(row.detail, /advisories incomplete/i);
      assert.match(row.detail, /air gap/);
    } finally {
      rmTemp(d);
    }
  });

  it("keeps the surface rows when the lookup throws", async () => {
    const d = advisoryProject();
    try {
      const rows = await checkDependencySurface(d, {
        advisories: async () => {
          throw new Error("boom");
        },
      });
      assert.ok(rows.find((r) => r.name === NAME));
      assert.equal(rows.find((r) => r.name === ADV)?.status, "skip");
    } finally {
      rmTemp(d);
    }
  });

  it("keeps cached advisory evidence without claiming a complete lookup", async () => {
    const d = advisoryProject();
    try {
      const rows = await checkDependencySurface(d, {
        advisories: async () => ({
          found: new Map([["used@1.0.0", ["GHSA-aaaa-bbbb-cccc"]]]),
          checked: false,
          note: "air gap",
        }),
      });
      const advisory = rows.find((r) => r.name === ADV);
      assert.equal(advisory?.status, "skip");
      assert.equal(advisory?.evidenceStatus, "partial");
      assert.deepEqual(advisory?.findingSources?.[0]?.evidence, {
        status: "missing",
        reported: [{ file: "package-lock.json", pattern: "GHSA-aaaa-bbbb-cccc" }],
      });
    } finally {
      rmTemp(d);
    }
  });
});

function simulatedOsv(answers: Record<string, unknown>): AdvisoryLookup {
  return (packages) =>
    loadAdvisories(packages, {
      post: async (_url, body) => {
        const { queries } = JSON.parse(body) as { queries: { package: { name: string } }[] };
        return JSON.stringify({ results: queries.map((q) => answers[q.package.name]) });
      },
      now: () => Date.UTC(2026, 0, 1),
      readCache: () => null,
      writeCache: () => {},
      offline: false,
    });
}

it("reports malformed OSV data as an incomplete advisory row", async (t) => {
  const d = advisoryProject();
  t.after(() => rmTemp(d));
  const rows = await checkDependencySurface(d, {
    advisories: simulatedOsv({ used: null, idle: { vulns: "invalid" } }),
  });

  const row = rows.find((r) => r.name === ADV);
  assert.ok(row);
  assert.equal(row.status, "skip");
  assert.equal(row.evidenceStatus, "malformed");
  assert.match(row.detail, /advisories incomplete/i);
  assert.equal(row.findingSources, undefined);
});

it("retains a live OSV advisory when a sibling answer is malformed", async (t) => {
  const d = advisoryProject();
  t.after(() => rmTemp(d));
  const rows = await checkDependencySurface(d, {
    advisories: simulatedOsv({ used: { vulns: [{ id: "GHSA-aaaa-bbbb-cccc" }] }, idle: null }),
  });

  const row = rows.find((r) => r.name === ADV);
  assert.ok(row);
  assert.equal(row.status, "skip");
  assert.equal(row.evidenceStatus, "partial");
  assert.match(row.detail, /retained 1 known advisory/i);
  assert.deepEqual(row.findingSources, [
    {
      package: { ecosystem: "npm", name: "used", version: "1.0.0" },
      evidence: {
        status: "missing",
        reported: [{ file: "package-lock.json", pattern: "GHSA-aaaa-bbbb-cccc" }],
      },
    },
  ]);
});

const withEnv = async (env: Record<string, string>, run: () => Promise<void>) => {
  const old = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  Object.assign(process.env, env);
  try {
    await run();
  } finally {
    for (const [k, v] of Object.entries(old)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
};

describe("advisoryOptionsFor", () => {
  it("gives no lookup unless asked for: package names must not leave by default", async () => {
    const d = project({ "package.json": {}, ".kit.toml": '[project]\nname = "t"\n' });
    try {
      await withEnv({ KIT_ADVISORIES: "" }, async () => {
        delete process.env.KIT_ADVISORIES;
        assert.deepEqual(await advisoryOptionsFor(d), {});
      });
    } finally {
      rmTemp(d);
    }
  });

  it("gives a lookup when [scan] advisories = true, and KIT_ADVISORIES=0 still wins", async () => {
    const d = project({
      "package.json": {},
      ".kit.toml": '[project]\nname = "t"\n\n[scan]\nadvisories = true\n',
    });
    try {
      await withEnv({ KIT_ADVISORIES: "" }, async () => {
        delete process.env.KIT_ADVISORIES;
        assert.ok((await advisoryOptionsFor(d)).advisories);
      });
      await withEnv({ KIT_ADVISORIES: "0" }, async () => {
        assert.deepEqual(await advisoryOptionsFor(d), {});
      });
    } finally {
      rmTemp(d);
    }
  });

  it("gives no lookup when KIT_ADVISORIES=0", async () => {
    const d = project({ "package.json": {} });
    try {
      await withEnv({ KIT_ADVISORIES: "0" }, async () => {
        assert.deepEqual(await advisoryOptionsFor(d), {});
      });
    } finally {
      rmTemp(d);
    }
  });

  it("makes no request in an air gap and says the answer is missing", async () => {
    const d = project({ "package.json": {} });
    try {
      await withEnv(
        {
          KIT_ADVISORIES: "1",
          KIT_AIRGAP: "1",
          KIT_ADVISORY_CACHE: join(d, "no-cache.json"),
        },
        async () => {
          const options = await advisoryOptionsFor(d);
          assert.ok(options.advisories);
          const got = await options.advisories([{ name: "x", version: "1.0.0" }]);
          assert.equal(got.checked, false);
          assert.match(got.note ?? "", /air gap/);
        },
      );
    } finally {
      rmTemp(d);
    }
  });
});

it("uses only cached evidence when the governed root declares an air gap", async (t) => {
  const d = project({
    "package.json": {},
    ".kit.toml": "[scan]\nadvisories = true\n[air_gap]\nenabled = false\n",
    "cache.json": {
      v: 2,
      entries: {
        "cached@1.0.0": {
          ids: ["GHSA-aaaa-bbbb-cccc"],
          fetchedAt: new Date().toISOString(),
          complete: true,
        },
      },
    },
  });
  t.after(() => rmTemp(d));
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ results: [{}] }));
  const packages = [
    { name: "cached", version: "1.0.0" },
    { name: "unseen", version: "1.0.0" },
  ];

  await withEnv(
    { KIT_ADVISORIES: "", KIT_AIRGAP: "0", KIT_ADVISORY_CACHE: join(d, "cache.json") },
    async () => {
      const { advisories } = await advisoryOptionsFor(d, true);
      assert.ok(advisories);
      const offline = await advisories(packages);
      assert.equal(offline.checked, false);
      assert.match(offline.note ?? "", /air gap/);
      assert.deepEqual(offline.found.get("cached@1.0.0"), ["GHSA-aaaa-bbbb-cccc"]);
      assert.equal(fetch.mock.callCount(), 0);

      const connected = (await advisoryOptionsFor(d)).advisories;
      assert.ok(connected);
      assert.equal((await connected(packages)).checked, true);
      assert.equal(fetch.mock.callCount(), 1);
    },
  );
});
