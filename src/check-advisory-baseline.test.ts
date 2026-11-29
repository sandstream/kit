/**
 * The verdict rules, separated from the mechanics so they can be tested without a package manager.
 *
 * Four states, and three of them are the interesting ones:
 *
 *   - **no baseline** → skip with the command to adopt one. Opt-in by construction: without a
 *     committed baseline there is no "new" to compare against, and warning about a choice nobody
 *     has made yet is noise.
 *   - **new advisory** → fail at the worst severity among the new ones, with remaining debt named
 *     so the size is visible without opening the file.
 *   - **stale entry** → fail as well. This is the rule that keeps the file honest: without it the
 *     baseline only grows, and a gate whose baseline nobody prunes stops meaning anything.
 *   - **audit could not run** → fail with `didNotRun`, never "no advisories found". An audit that
 *     did not happen is not a clean audit, which is the false green this whole area keeps producing.
 */

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, mkdirSync, readFileSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkAdvisoryBaseline } from "./check-advisory-baseline.js";
import { securityCheckToJson } from "./check-run.js";
import { npmAuditInventoryDigest, npmAuditJsonDigest } from "./npm-audit-identity.js";
import {
  ADVISORY_BASELINE_FILE,
  readBaseline,
  renderBaseline,
  runAudit,
  writeBaseline,
  type Advisory,
} from "./advisory-baseline.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function repo(opts: { baseline?: Advisory[]; lockfile?: string } = {}): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-adv-check-"));
  if (opts.baseline) {
    mkdirSync(join(dir, ".kit"), { recursive: true });
    writeFileSync(join(dir, ADVISORY_BASELINE_FILE), renderBaseline(opts.baseline));
  }
  if (opts.lockfile) writeFileSync(join(dir, opts.lockfile), "");
  return dir;
}

const adv = (id: string, severity: Advisory["severity"]): Advisory => ({
  id,
  package: "p",
  severity,
  title: "t",
});

const oldId = "GHSA-2222-3333-4444";
const newId = "GHSA-5555-6666-7777";

function auditFixture(dir: string, total: number) {
  const lock = join(dir, "npm-shrinkwrap.json");
  writeFileSync(
    lock,
    JSON.stringify({
      lockfileVersion: 3,
      packages: { "": { name: "fixture" }, "node_modules/reviewed": { version: "1.0.0" } },
    }),
  );
  const report = {
    auditReportVersion: 2,
    vulnerabilities: {
      reviewed: {
        name: "reviewed",
        severity: "high",
        via: [{ severity: "high", url: "https://github.com/advisories/" + newId }],
      },
    },
    metadata: {
      vulnerabilities: { info: 0, low: 0, moderate: 0, high: 1, critical: 0, total: 1 },
      dependencies: { total },
    },
  };
  const observation = {
    state: "complete",
    report: npmAuditJsonDigest(report),
    lock: npmAuditJsonDigest(realpathSync(lock)),
    inventory: npmAuditInventoryDigest([["node_modules/reviewed", "reviewed", "1.0.0"]]),
  };
  return (root: string, runner: Parameters<typeof runAudit>[1]) =>
    runAudit(root, {
      ...runner,
      command: [
        process.execPath,
        "-e",
        "process.stdout.write(process.argv[1]); " +
          "process.stderr.write(`KIT_NPM_AUDIT_OBSERVATION ${process.env.KIT_NPM_AUDIT_OBSERVATION} ${process.argv[2]}\\n`); " +
          "process.exitCode = 1",
        JSON.stringify(report),
        JSON.stringify(observation),
      ],
    });
}

it("publishes a complete baseline and preserves a later edit", async () => {
  const dir = repo();
  try {
    const results = await Promise.all([
      writeBaseline(dir, [adv(oldId, "moderate")], { status: "missing" }),
      writeBaseline(dir, [adv(newId, "high")], { status: "missing" }),
    ]);
    assert.deepEqual([...results].sort(), [false, true]);
    const original = readBaseline(dir);
    assert.equal(original.status, "complete");
    if (original.status !== "complete") return;
    const file = join(dir, ADVISORY_BASELINE_FILE);
    const content = renderBaseline([adv(newId, "high"), adv(oldId, "moderate")]);
    writeFileSync(file, content);
    assert.equal(await writeBaseline(dir, [], original), false);
    assert.equal(readFileSync(file, "utf8"), content);
    const current = readBaseline(dir);
    assert.equal(current.status, "complete");
    if (current.status !== "complete") return;
    const changes = [[], [adv(newId, "high")]];
    const updates = await Promise.all(
      changes.map((entries) => writeBaseline(dir, entries, current)),
    );
    assert.deepEqual([...updates].sort(), [false, true]);
    assert.equal(readFileSync(file, "utf8"), renderBaseline(changes[updates.indexOf(true)]));
  } finally {
    rmTemp(dir);
  }
});

describe("checkAdvisoryBaseline", () => {
  it("skips, naming the command that adopts it, when no baseline is committed", async () => {
    const dir = repo({ lockfile: "package-lock.json" });
    try {
      const r = await checkAdvisoryBaseline(dir);
      assert.equal(r.status, "skip");
      assert.match(r.detail, /kit security advisories --accept/);
    } finally {
      rmTemp(dir);
    }
  });

  it("fails on a malformed existing baseline and preserves its bytes", async () => {
    const dir = repo({ baseline: [] });
    try {
      const file = join(dir, ADVISORY_BASELINE_FILE);
      for (const contents of [
        '{"advisories":',
        '{"advisories":null}',
        '{"advisories":[]}',
        '{"advisories":{"GHSA-2222-3333-4444":{"package":"p","severity":"typo","title":""}}}',
        JSON.stringify({
          advisories: {
            [oldId]: { package: "p", severity: "low", title: "t" },
            [oldId.toLowerCase()]: { package: "p", severity: "low", title: "t" },
          },
        }),
      ]) {
        writeFileSync(file, contents);
        const result = await checkAdvisoryBaseline(dir);
        assert.equal(result.status, "fail");
        assert.equal(result.evidenceStatus, "malformed");
        assert.equal(result.didNotRun, true);
        assert.equal(result.findingSources, undefined);
        assert.match(result.detail, /\.kit\/advisories\.json/);
        assert.equal(readFileSync(file, "utf8"), contents);
      }
    } finally {
      rmTemp(dir);
    }
  });

  it("treats a directory at the baseline path as unavailable", async () => {
    const dir = repo();
    try {
      mkdirSync(join(dir, ADVISORY_BASELINE_FILE), { recursive: true });
      const result = await checkAdvisoryBaseline(dir);
      assert.equal(result.status, "fail");
      assert.equal(result.evidenceStatus, "unavailable");
    } finally {
      rmTemp(dir);
    }
  });
});

describe("checkAdvisoryBaseline finding sources", () => {
  it("retains the new advisory and stale baseline entry when npm verifies its scope", async () => {
    const dir = repo({ baseline: [] });
    try {
      const entry = (name: string) =>
        JSON.stringify({ package: name, severity: "low", title: "t" });
      const body = [
        "\uFEFF{",
        '  "advisories": {"' + oldId + '":' + entry("shadowed") + "},",
        '  "\\u0061dvisories": {',
        '    "' + oldId.toLowerCase() + '":' + entry("overwritten") + ",",
        '    "ghsa-\\u0032222-3333-4444":' + entry("p"),
        "  }",
        "}",
      ].join("\r\n");
      writeFileSync(join(dir, ADVISORY_BASELINE_FILE), body);
      const result = securityCheckToJson(await checkAdvisoryBaseline(dir, auditFixture(dir, 1)));
      assert.equal(result.evidenceStatus, "complete");
      assert.equal(result.hasFindings, true);
      assert.equal(result.scanIncomplete, undefined);
      assert.deepEqual(result.findingSources, [
        {
          severity: "high",
          package: { ecosystem: "npm", name: "reviewed" },
          evidence: {
            status: "missing",
            reported: [{ file: "npm-shrinkwrap.json", pattern: newId }],
          },
        },
        {
          severity: "low",
          package: { ecosystem: "npm", name: "p" },
          evidence: {
            status: "located",
            locations: [{ file: ADVISORY_BASELINE_FILE, line: 5, pattern: oldId }],
          },
        },
      ]);
    } finally {
      rmTemp(dir);
    }
  });

  it("retains the readable advisory and withholds stale debt and lockfile attribution on a scope mismatch", async () => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    try {
      const result = await checkAdvisoryBaseline(dir, auditFixture(dir, 2));
      assert.equal(result.evidenceStatus, "partial");
      assert.equal(result.scanIncomplete, true);
      assert.equal(result.hasFindings, true);
      assert.deepEqual(result.findingSources, [
        {
          severity: "high",
          package: { ecosystem: "npm", name: "reviewed" },
          evidence: { status: "missing", reported: [{ pattern: newId }] },
        },
      ]);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("checkAdvisoryBaseline snapshot evidence", () => {
  it("locates stale debt when the audit confirms there are no current advisories", async (t) => {
    const dir = repo({ baseline: [adv(oldId, "low")], lockfile: "package-lock.json" });
    t.after(() => rmTemp(dir));
    const result = securityCheckToJson(
      await checkAdvisoryBaseline(dir, () => ({
        advisories: [],
        manager: "npm",
        evidenceStatus: "complete-empty",
      })),
    );
    assert.equal(result.status, "fail");
    assert.equal(result.evidenceStatus, "complete");
    assert.equal(result.didNotRun, undefined);
    assert.equal(result.scanIncomplete, undefined);
    assert.deepEqual(
      result.findingSources?.map(({ evidence }) => evidence),
      [
        {
          status: "located",
          locations: [{ file: ADVISORY_BASELINE_FILE, line: 3, pattern: oldId }],
        },
      ],
    );
  });

  it("withholds local lines when the baseline moves during the audit", async () => {
    const dir = repo({ baseline: [adv(oldId, "moderate")] });
    try {
      const audit = auditFixture(dir, 1);
      const result = await checkAdvisoryBaseline(dir, (root, runner) => {
        const result = audit(root, runner);
        writeFileSync(
          join(dir, ADVISORY_BASELINE_FILE),
          "\n" + renderBaseline([adv(oldId, "moderate")]),
        );
        return result;
      });
      assert.equal(result.status, "fail");
      assert.equal(result.evidenceStatus, "stale");
      assert.equal(result.didNotRun, true);
      assert.match(result.detail, /baseline.*changed/i);
      assert.deepEqual(
        result.findingSources?.map(({ evidence }) => evidence),
        [
          {
            status: "missing",
            reported: [{ file: "npm-shrinkwrap.json", pattern: newId }],
          },
        ],
      );
    } finally {
      rmTemp(dir);
    }
  });
});

describe("checkAdvisoryBaseline without a complete scan", () => {
  it("skips with a reason when there is no lockfile to audit against", async () => {
    const dir = repo({ baseline: [adv("GHSA-2222-3333-4444", "high")] });
    try {
      const r = await checkAdvisoryBaseline(dir);
      assert.equal(r.status, "skip");
      assert.match(r.detail, /no lockfile/);
    } finally {
      rmTemp(dir);
    }
  });

  it("skips under an air-gap posture rather than pretending the registry answered", async () => {
    const dir = repo({
      baseline: [adv("GHSA-2222-3333-4444", "high")],
      lockfile: "package-lock.json",
    });
    const prev = process.env.KIT_AIRGAP;
    process.env.KIT_AIRGAP = "1";
    try {
      const r = await checkAdvisoryBaseline(dir, () => assert.fail("audit must not start"));
      assert.equal(r.status, "skip");
      assert.match(r.detail, /air-gap/);
    } finally {
      if (prev === undefined) delete process.env.KIT_AIRGAP;
      else process.env.KIT_AIRGAP = prev;
      rmTemp(dir);
    }
  });
});

describe("checkAdvisoryBaseline when coverage is unavailable", () => {
  it("skips a valid baseline under local or inherited air gap", async (t) => {
    const dir = repo({ baseline: [], lockfile: "package-lock.json" });
    t.after(() => rmTemp(dir));
    const audit = () => assert.fail("audit must not start");

    const inherited = await checkAdvisoryBaseline(
      dir,
      audit,
      "Package advisory checks are unavailable in air-gap mode.",
    );
    assert.equal(inherited.status, "skip");
    assert.match(inherited.detail, /air-gap/i);

    writeFileSync(join(dir, ".kit.toml"), "version = 1\n[air_gap]\nenabled = true\n");
    const local = await checkAdvisoryBaseline(dir, audit);
    assert.equal(local.status, "skip");
    assert.match(local.detail, /air-gap/i);
  });

  it("still reports a missing or malformed baseline under air gap", async (t) => {
    const dir = repo();
    t.after(() => rmTemp(dir));
    const audit = () => assert.fail("audit must not start");

    const refusal = "Could not verify the local air-gap setting.";
    const missing = await checkAdvisoryBaseline(dir, audit, refusal);
    assert.equal(missing.status, "skip");
    assert.match(missing.detail, /no \.kit\/advisories\.json/);

    mkdirSync(join(dir, ".kit"));
    writeFileSync(join(dir, ADVISORY_BASELINE_FILE), "{");
    const malformed = await checkAdvisoryBaseline(dir, audit, refusal);
    assert.equal(malformed.status, "fail");
    assert.equal(malformed.evidenceStatus, "malformed");
  });

  it("fails with didNotRun when the audit itself could not produce a result", async () => {
    // A lockfile for a manager that is not installed here: the command cannot run, and the result
    // must not read as "no advisories".
    const dir = repo({
      baseline: [adv("GHSA-2222-3333-4444", "high")],
      lockfile: "pnpm-lock.yaml",
    });
    const prev = process.env.PATH;
    process.env.PATH = "/nonexistent";
    try {
      const r = await checkAdvisoryBaseline(dir);
      assert.equal(r.status, "fail");
      assert.equal(r.didNotRun, true, "an audit that did not happen is not a clean audit");
    } finally {
      process.env.PATH = prev;
      rmTemp(dir);
    }
  });
});
