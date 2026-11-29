import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import type { SourceEvidence } from "../reported-source-evidence.js";
import type { PrescanDiff } from "../security-prescan-diff.js";
import type { PrescanFinding } from "../security-prescan.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const FIRST = "2026-01-01T00:00:00.000Z";
const SECOND = "2026-01-02T00:00:00.000Z";
const FILE = "package-lock.json";
const ADVISORY = "GHSA-2222-3333-4444";
const label = { file: FILE, pattern: ADVISORY };
const valid: SourceEvidence = {
  status: "located",
  locations: [{ ...label, line: 7 }],
};
const invalid: SourceEvidence = {
  status: "located",
  locations: [{ ...label, file: FILE + "\0fixture", line: 0 }],
  reported: [label],
};

type Comparison = Pick<PrescanDiff, "added" | "reportGaps"> & {
  addedCount: number;
  removedCount: number;
  unchangedCount: number;
};

async function fixture(t: TestContext) {
  const temporary = await mkdtemp(join(tmpdir(), "kit-prescan-diff-sources-"));
  t.after(() => rmTemp(temporary));
  const root = await realpath(temporary);
  const home = join(root, "home");
  await mkdir(home);
  const env = {
    HOME: home,
    USERPROFILE: home,
    XDG_CONFIG_HOME: join(home, "config"),
    KIT_AIRGAP: "1",
    KIT_AUDIT_ANCHOR: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_NON_INTERACTIVE: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_READ_ONLY: "0",
  };
  const legacy = (timestamp: string): PrescanFinding => ({
    timestamp,
    repo: join(root, "synthetic-project"),
    category: "npm-audit",
    severity: "high",
    detail: "Synthetic package advisory",
  });
  const active = (timestamp: string, evidence: SourceEvidence): PrescanFinding => ({
    ...legacy(timestamp),
    hasFindings: true,
    evidenceStatus: "complete",
    expectedReportedFindingCount: 1,
    findingSources: [
      {
        severity: "high",
        package: { ecosystem: "npm", name: "fixture-package", version: "1.0.0" },
        evidence,
      },
    ],
  });
  async function writeReport(name: string, findings: PrescanFinding[]) {
    const path = join(root, name + ".jsonl");
    await writeFile(path, findings.map((row) => JSON.stringify(row)).join("\n") + "\n");
    return path;
  }
  async function compare(before: PrescanFinding[], after: PrescanFinding[]) {
    const baseline = await writeReport("baseline", before);
    const latest = await writeReport("latest", after);
    const run = await runCli(
      ["security", "prescan-diff", baseline, latest, "--format=json"],
      root,
      env,
    );
    assert.ok(run.stdout, run.stderr);
    return { ...run, json: JSON.parse(run.stdout) as Comparison };
  }
  return { active, compare, legacy };
}

it("flags an unchanged prescan finding with an invalid saved coordinate", async (t) => {
  const { active, compare } = await fixture(t);
  const { exitCode, json } = await compare([active(FIRST, valid)], [active(SECOND, invalid)]);
  assert.equal(exitCode, 1);
  assert.equal(json.addedCount, 0);
  assert.equal(json.removedCount, 0);
  assert.equal(json.unchangedCount, 1);
  assert.deepEqual(json.reportGaps, [{ report: "latest", status: "partial" }]);
});

it("keeps a high prescan finding and its safe label despite an invalid line", async (t) => {
  const { active, compare } = await fixture(t);
  const { exitCode, json, stdout } = await compare([], [active(SECOND, invalid)]);
  assert.equal(exitCode, 1);
  assert.equal(json.addedCount, 1);
  assert.deepEqual(json.reportGaps, [{ report: "latest", status: "partial" }]);
  const [finding] = json.added;
  assert.equal(finding?.severity, "high");
  assert.equal(finding?.hasFindings, true);
  const evidence = finding?.findingSources?.[0]?.evidence;
  assert.ok(evidence);
  assert.notEqual(evidence.status, "located");
  assert.deepEqual(evidence.reported, [label]);
  assert.doesNotMatch(stdout, /package-lock\.json\\u0000fixture|"line"\s*:\s*0\b/);
});

it("compares legacy prescan rows without source fields as unchanged", async (t) => {
  const { compare, legacy } = await fixture(t);
  const { exitCode, json } = await compare([legacy(FIRST)], [legacy(SECOND)]);
  assert.equal(exitCode, 0);
  assert.equal(json.addedCount, 0);
  assert.equal(json.removedCount, 0);
  assert.equal(json.unchangedCount, 1);
  assert.equal(json.reportGaps, undefined);
});
