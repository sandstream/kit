import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runCli, type CliResult } from "../cli-run.test-support.js";
import type { PrescanFinding, PrescanReport } from "../security-prescan.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const workflowOptions = ["--deep", "--only=workflow-drift"] as const;
const auditOptions = ["--deep", "--only=audit-gap"] as const;
const workflow = [
  "name: Fixture workflow",
  "on: push",
  "jobs:",
  "  check:",
  "    runs-on: ubuntu-latest",
  "    steps:",
  "      - run: echo fixture",
  "",
].join("\n");

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-prescan-selection-")));
  t.after(() => rmTemp(root));
  const repo = join(root, "repo");
  const home = join(root, "home");
  const workflows = join(repo, ".github", "workflows");
  mkdirSync(workflows, { recursive: true });
  mkdirSync(home);
  execFileSync("git", ["init", "-q", "--template="], {
    cwd: repo,
    env: { ...process.env, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: join(home, "gitconfig") },
  });
  writeFileSync(join(workflows, "build.yml"), workflow);
  const env = {
    HOME: home,
    USERPROFILE: home,
    KIT_AIRGAP: "1",
    KIT_AUDIT_ANCHOR: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_NON_INTERACTIVE: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_READ_ONLY: "0",
  };
  return {
    compare: (older: string, newer: string) =>
      runCli(["security", "prescan-diff", older, newer, "--format=json"], repo, env),
    prescan: (...flags: string[]) =>
      runCli(["security", "prescan", repo, "--format=json", ...flags], repo, env),
    fixWorkflow: () => writeFileSync(join(workflows, "kit-security.yml"), workflow),
    invalidWorkflow: () => mkdirSync(join(workflows, "kit-security.yml")),
    legacyPath: join(home, "legacy-latest.jsonl"),
  };
}

it("reports incomplete coverage when an explicitly selected workflow path is not a file", async (t) => {
  const f = fixture(t);
  f.invalidWorkflow();
  const result = await f.prescan(...workflowOptions);
  assert.equal(result.exitCode, 1, result.stdout + result.stderr);
  assert.match(result.stderr, /workflow-drift prescan coverage is incomplete/);
  const report = JSON.parse(result.stdout) as PrescanReport;
  assert.equal(report.findings[0]?.evidenceStatus, "unsupported");
  assert.equal(report.coveragePath, undefined);
});

type Fixture = ReturnType<typeof fixture>;

function savedScan(result: CliResult): { path: string; findings: PrescanFinding[] } {
  assert.equal(result.exitCode, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as PrescanReport;
  assert.equal(report.repoCount, 1);
  assert.ok(report.reportPath);
  return { path: report.reportPath, findings: report.findings };
}

async function savedBaseline(f: Fixture) {
  const report = savedScan(await f.prescan(...workflowOptions));
  assert.deepEqual(
    report.findings.map(({ category }) => category),
    ["workflow-drift"],
  );
  const [finding] = report.findings;
  return { path: report.path, finding };
}

type Comparison = {
  addedCount: number;
  removedCount: number;
  unchangedCount: number;
  unverified?: PrescanFinding[];
};

function assertUnverified(run: CliResult, finding: PrescanFinding): void {
  assert.equal(run.exitCode, 1, run.stdout + run.stderr);
  const result = JSON.parse(run.stdout) as Comparison;
  assert.equal(result.addedCount, 0);
  assert.equal(result.removedCount, 0);
  const prior = result.unverified?.map(({ repo, category, detail }) => ({
    repo,
    category,
    detail,
  }));
  assert.deepEqual(prior, [
    { repo: finding.repo, category: "workflow-drift", detail: finding.detail },
  ]);
}

function assertCompared(run: CliResult, removed: number, unchanged: number): void {
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  const result = JSON.parse(run.stdout) as Comparison;
  assert.equal(result.addedCount, 0);
  assert.equal(result.removedCount, removed);
  assert.equal(result.unchangedCount, unchanged);
  assert.equal(result.unverified?.length ?? 0, 0);
}

it("keeps a workflow finding unverified in a live comparison that only runs audit-gap", async (t) => {
  const f = fixture(t);
  const baseline = await savedBaseline(f);
  const run = await f.prescan(...auditOptions, "--vs-baseline=" + baseline.path);
  assertUnverified(run, baseline.finding);
});

it("keeps a workflow finding unverified when the saved latest report only ran audit-gap", async (t) => {
  const f = fixture(t);
  const baseline = await savedBaseline(f);
  const latest = savedScan(await f.prescan(...auditOptions));
  assert.deepEqual(latest.findings, []);
  assertUnverified(await f.compare(baseline.path, latest.path), baseline.finding);
});

for (const [mode, flags] of [
  ["explicit skip", ["--deep", "--only=workflow-drift,audit-gap", "--skip=workflow-drift"]],
  ["default tier", ["--only=workflow-drift,audit-gap"]],
] as const) {
  it("does not resolve a workflow finding omitted by " + mode, async (t) => {
    const f = fixture(t);
    const baseline = await savedBaseline(f);
    const run = await f.prescan(...flags, "--vs-baseline=" + baseline.path);
    assertUnverified(run, baseline.finding);
  });
}

it("reports unchanged and resolved workflow findings when the same check ran", async (t) => {
  const f = fixture(t);
  const baseline = await savedBaseline(f);
  const live = () => f.prescan(...workflowOptions, "--vs-baseline=" + baseline.path);
  const unchanged = savedScan(await f.prescan(...workflowOptions));
  assertCompared(await live(), 0, 1);
  assertCompared(await f.compare(baseline.path, unchanged.path), 0, 1);

  f.fixWorkflow();
  const fixed = savedScan(await f.prescan(...workflowOptions));
  assert.deepEqual(fixed.findings, []);
  assertCompared(await live(), 1, 0);
  assertCompared(await f.compare(baseline.path, fixed.path), 1, 0);
});

it("keeps a workflow finding unresolved when the latest saved report has no coverage companion", async (t) => {
  const f = fixture(t);
  const baseline = await savedBaseline(f);
  f.fixWorkflow();
  const latest = savedScan(await f.prescan(...workflowOptions));
  assert.deepEqual(latest.findings, []);
  copyFileSync(latest.path, f.legacyPath);
  assertUnverified(await f.compare(baseline.path, f.legacyPath), baseline.finding);
});
