/**
 * `kit gha-audit` looks up the GitHub Actions a workflow uses in OSV's "GitHub Actions" ecosystem.
 * OSV is mocked: no test makes a network call. The record is shape only: it copies the id and the
 * range of GHSA-mrrh-fwg8-r2c3 (tj-actions/changed-files, fixed in 46.0.1), not its text.
 */
import { afterEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  auditActionAdvisories,
  runActionAdvisories,
  sortActionUses,
  type ActionAdvisoryDeps,
} from "./gha-action-advisories.js";

const ACTION = "tj-actions/changed-files";
const ID = "GHSA-mrrh-fwg8-r2c3";
const SHA = "0123456789abcdef0123456789abcdef01234567";

const RECORD = {
  id: ID,
  summary: "fixture summary",
  aliases: ["CVE-0000-00001"],
  database_specific: { severity: "MODERATE" },
  affected: [
    {
      package: { name: ACTION, ecosystem: "GitHub Actions" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "46.0.1" }] }],
    },
  ],
};

const workflow = (uses: string) => [
  {
    file: "ci.yml",
    text: `on: push\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ${uses}\n`,
  },
];

interface Calls {
  urls: string[];
  bodies: unknown[];
  kev: string[][];
}

/** OSV with RECORD filed under ACTION; every other name has none. */
function mockOsv(over: Partial<ActionAdvisoryDeps> = {}, kevListed: string[] = []) {
  const calls: Calls = { urls: [], bodies: [], kev: [] };
  const deps: ActionAdvisoryDeps = {
    offline: false,
    post: async (url, body) => {
      calls.urls.push(url);
      const doc = JSON.parse(body) as {
        queries?: { package: { name: string } }[];
        package?: { name: string };
      };
      calls.bodies.push(doc);
      if (url.endsWith("/querybatch")) {
        return JSON.stringify({
          results: (doc.queries ?? []).map((q) =>
            q.package.name === ACTION ? { vulns: [{ id: ID, modified: "x" }] } : {},
          ),
        });
      }
      return JSON.stringify(doc.package?.name === ACTION ? { vulns: [RECORD] } : {});
    },
    kev: async (cves) => {
      calls.kev.push(cves);
      return { listed: new Set(kevListed) };
    },
    ...over,
  };
  return { deps, calls };
}

describe("auditActionAdvisories", () => {
  it("reports a release tag inside the advisory's range, with the id and the first fixed version", async () => {
    const { deps } = mockOsv();
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v45.0.7`), deps);
    assert.equal(rows.length, 1);
    const [row] = rows;
    assert.equal(row.name, `vulnerable action ${ACTION}@v45.0.7 ${ID} (ci.yml)`);
    assert.equal(row.severity, "medium");
    assert.equal(row.status, "warn");
    assert.match(row.detail, /^ci\.yml:6: /);
    assert.match(row.detail, new RegExp(`affected by ${ID}`));
    assert.match(row.detail, /first fixed version: 46\.0\.1/);
    assert.match(row.suggestion ?? "", /46\.0\.1 or later/);
  });

  it("reports nothing for the fixed version, and says what it checked", async () => {
    const { deps } = mockOsv();
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v46.0.1`), deps);
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["action advisories", "pass"]],
    );
    assert.match(rows[0].detail, /^1 action version\(s\) checked .*none known/);
  });

  it("reads the version from the comment after a SHA pin", async () => {
    const { deps } = mockOsv();
    const rows = await auditActionAdvisories(workflow(`${ACTION}@${SHA} # v45.0.7`), deps);
    assert.equal(rows[0]?.name, `vulnerable action ${ACTION}@v45.0.7 ${ID} (ci.yml)`);
  });

  it("does not guess the version of a SHA pin without a comment: not checked, nothing sent", async () => {
    const { deps, calls } = mockOsv();
    const rows = await auditActionAdvisories(workflow(`${ACTION}@${SHA}`), deps);
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["action advisories: not checked", "skip"]],
    );
    assert.match(rows[0].detail, /1 SHA pin\(s\) with no version comment.*ci\.yml:6 tj-actions/);
    assert.equal(calls.urls.length, 0);
  });

  it("counts a moving tag as not checked without reporting it again", async () => {
    const { deps, calls } = mockOsv();
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v45`), deps);
    assert.deepEqual(
      rows.map((r) => r.name),
      ["action advisories: not checked"],
    );
    assert.match(rows[0].detail, /1 moving tag or branch ref\(s\), reported above as unpinned/);
    assert.equal(calls.urls.length, 0);
  });
});

describe("auditActionAdvisories when OSV or KEV cannot answer", () => {
  it("fails closed when OSV cannot be reached: a could-not-check row, never a pass", async () => {
    const { deps } = mockOsv({
      post: async () => {
        throw new Error("getaddrinfo ENOTFOUND");
      },
    });
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v46.0.1`), deps);
    assert.deepEqual(
      rows.map((r) => [r.name, r.status, r.severity]),
      [["action advisories: could not check", "warn", "medium"]],
    );
    assert.match(rows[0].detail, /OSV lookup failed: getaddrinfo ENOTFOUND/);
  });

  it("fails closed on an answer it cannot read", async () => {
    const { deps } = mockOsv({ post: async () => JSON.stringify({ results: [] }) });
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v46.0.1`), deps);
    assert.equal(rows[0]?.name, "action advisories: could not check");
  });

  it("sends nothing in an air gap and says so", async () => {
    const { deps, calls } = mockOsv({ offline: true });
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v45.0.7`), deps);
    assert.equal(rows[0]?.name, "action advisories: could not check");
    assert.match(rows[0].detail, /air gap/);
    assert.equal(calls.urls.length, 0);
  });
});

describe("auditActionAdvisories requests and KEV", () => {
  it("asks once for every name, fetches records only for names that have some", async () => {
    const { deps, calls } = mockOsv();
    const wf = [
      ...workflow(`${ACTION}@v45.0.7`),
      ...workflow(`example-org/example-action/sub@v1.0.0`),
    ];
    await auditActionAdvisories(wf, deps);
    assert.equal(calls.urls.filter((u) => u.endsWith("/querybatch")).length, 1);
    const asked = (
      calls.bodies[0] as { queries: { package: { name: string; ecosystem: string } }[] }
    ).queries;
    assert.ok(asked.every((q) => q.package.ecosystem === "GitHub Actions"));
    assert.deepEqual(
      asked.map((q) => q.package.name),
      [ACTION, "example-org/example-action/sub", "example-org/example-action"],
    );
    assert.equal(calls.urls.filter((u) => u.endsWith("/v1/query")).length, 1);
  });

  it("raises a CISA KEV-listed advisory to high and fails", async () => {
    const { deps, calls } = mockOsv({}, ["CVE-0000-00001"]);
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v45.0.7`), deps);
    assert.deepEqual(calls.kev, [["CVE-0000-00001"]]);
    assert.equal(rows[0]?.severity, "high");
    assert.equal(rows[0]?.status, "fail");
    assert.match(rows[0].detail, /CISA KEV or ENISA EU KEV: exploited in the wild/);
  });

  it("keeps the advisory's severity and says so when KEV cannot be read", async () => {
    const { deps } = mockOsv({
      kev: async () => {
        throw new Error("offline");
      },
    });
    const rows = await auditActionAdvisories(workflow(`${ACTION}@v45.0.7`), deps);
    assert.equal(rows[0]?.severity, "medium");
    assert.match(rows[0].detail, /known-exploited lists not checked: offline/);
  });
});

describe("sortActionUses", () => {
  it("skips local and docker actions", () => {
    const sorted = sortActionUses([
      ...workflow("./.github/actions/x@v1.0.0"),
      ...workflow("docker://alpine@v1.0.0"),
    ]);
    assert.deepEqual(sorted, { versioned: [], noVersion: [], moving: 0 });
  });
});

const ON = { KIT_ADVISORIES: "1" };

describe("runActionAdvisories", () => {
  let dir = "";
  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  const repo = (kitToml?: string): string => {
    const root = mkdtempSync(join(tmpdir(), "kit-gha-osv-"));
    mkdirSync(join(root, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(root, ".github", "workflows", "ci.yml"),
      workflow(`${ACTION}@v45.0.7`)[0].text,
    );
    if (kitToml !== undefined) writeFileSync(join(root, ".kit.toml"), kitToml);
    return root;
  };

  it("reads .github/workflows and says nothing without it", async () => {
    dir = mkdtempSync(join(tmpdir(), "kit-gha-osv-"));
    const { deps } = mockOsv();
    assert.deepEqual(await runActionAdvisories(dir, { deps, env: ON }), []);
    mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(dir, ".github", "workflows", "ci.yml"),
      workflow(`${ACTION}@v45.0.7`)[0].text,
    );
    const rows = await runActionAdvisories(dir, { deps, env: ON });
    assert.equal(rows[0]?.name, `vulnerable action ${ACTION}@v45.0.7 ${ID} (ci.yml)`);
  });

  it("asks nothing with KIT_ADVISORIES=0", async () => {
    dir = mkdtempSync(join(tmpdir(), "kit-gha-osv-"));
    mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
    writeFileSync(
      join(dir, ".github", "workflows", "ci.yml"),
      workflow(`${ACTION}@v45.0.7`)[0].text,
    );
    const { deps, calls } = mockOsv();
    const rows = await runActionAdvisories(dir, { deps, env: { KIT_ADVISORIES: "0" } });
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["action advisories: not checked", "skip"]],
    );
    assert.equal(calls.urls.length, 0);
  });

  it("reads the air gap from the environment when there is no .kit.toml, and sends nothing", async () => {
    dir = repo();
    const rows = await runActionAdvisories(dir, { env: { ...ON, KIT_AIRGAP: "1" } });
    assert.equal(rows[0]?.name, "action advisories: could not check");
    assert.match(rows[0].detail, /air gap/);
  });

  it("counts a .kit.toml it cannot read as an air gap", async () => {
    dir = repo("[[[ not toml");
    const rows = await runActionAdvisories(dir, { env: ON });
    assert.equal(rows[0]?.name, "action advisories: could not check");
    assert.match(rows[0].detail, /air gap/);
  });
  it("is off by default, so no action name leaves the machine unasked", async () => {
    dir = repo();
    const { deps, calls } = mockOsv();
    const rows = await runActionAdvisories(dir, { deps, env: {} });
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["action advisories: not checked", "skip"]],
    );
    assert.match(rows[0].detail, /off by default/);
    assert.equal(calls.urls.length, 0);
  });

  it("is on with [scan] advisories = true in .kit.toml", async () => {
    dir = repo("[scan]\nadvisories = true\n");
    const { deps } = mockOsv();
    const rows = await runActionAdvisories(dir, { deps, env: {} });
    assert.equal(rows[0]?.name, `vulnerable action ${ACTION}@v45.0.7 ${ID} (ci.yml)`);
  });
});
