import assert from "node:assert/strict";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import { integrity } from "../incoming-trust/npm-lock.test-support.js";
import type { NpmLockDriftChange, NpmLockDriftIntent } from "../incoming-trust/npm-lock-drift.js";
import { commit, git, repo, write } from "../post-pull-audit.test-support.js";

const WORKFLOW = ".github/workflows/ci.yml";
const UNRELATED = Array.from({ length: 44 }, (_, index) => `unrelated-${index + 1}`);
const ALPHA = "node_modules/alpha";

type Revision = { alpha: string; unrelated?: number; ambiguousCi?: boolean };
type Range = { base: string; head: string };
type Counts = Record<NpmLockDriftChange["scope"], number>;
type LockfileDrift = {
  status: "warning" | "verified" | "unverified";
  reason?: string;
  base?: string;
  head?: string;
  intent?: NpmLockDriftIntent;
  counts?: Counts;
  changes?: NpmLockDriftChange[];
  regeneration?: {
    status: "candidate-required" | "verified" | "unverified";
    revision?: string;
    scope: "disposable-worktree";
    argv: string[];
  };
};
type VerifyPull = {
  coverage?: { lockfileDependencies: string };
  lockfileDrift?: LockfileDrift;
};

function archive(name: string, version: string) {
  return {
    version,
    integrity,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
  };
}

function workflow(ambiguousCi: boolean | undefined): string {
  return [
    "on: [pull_request]",
    "jobs:",
    "  verify:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "      - run: npm ci --ignore-scripts",
    ...(ambiguousCi ? ["      - run: npm ci --ignore-scripts --omit=dev"] : []),
    "",
  ].join("\n");
}

function revision(dir: string, { alpha, unrelated, ambiguousCi }: Revision): string {
  const identity = { name: "lockfile-fixture", version: "1.0.0" };
  const root = { ...identity, dependencies: { consumer: "1.0.0", sibling: "1.0.0" } };
  const additions = UNRELATED.slice(0, unrelated ?? 0);
  const dependencies = Object.fromEntries(additions.map((name) => [name, "1.0.0"]));
  const packages = {
    "": root,
    "node_modules/consumer": {
      ...archive("consumer", "1.0.0"),
      dependencies: { alpha: "^1.0.0" },
    },
    "node_modules/sibling": { ...archive("sibling", "1.0.0"), dependencies },
    [ALPHA]: archive("alpha", alpha),
    ...Object.fromEntries(
      additions.map((name) => [`node_modules/${name}`, archive(name, "1.0.0")]),
    ),
  };
  write(dir, "package.json", JSON.stringify({ ...root, overrides: { alpha } }));
  write(dir, "package-lock.json", JSON.stringify({ ...identity, lockfileVersion: 3, packages }));
  write(dir, WORKFLOW, workflow(ambiguousCi));
  commit(dir);
  return git(dir, "rev-parse", "HEAD");
}

function fixture(t: TestContext, head: Revision): { dir: string; range: Range } {
  const dir = repo(t);
  return { dir, range: { base: revision(dir, { alpha: "1.0.0" }), head: revision(dir, head) } };
}

function regeneratedRevision(dir: string, range: Range, candidate: Revision): string {
  git(dir, "checkout", "--detach", "--quiet", range.base);
  return revision(dir, candidate);
}

async function verify(dir: string, range: Range, drift = true, flags: string[] = []) {
  const result = await runCli(
    [
      "security",
      "verify-pull",
      ...(drift ? ["--lockfile-drift"] : []),
      "--base",
      range.base,
      "--head",
      range.head,
      "--json",
      ...flags,
    ],
    dir,
    {
      GIT_CONFIG_GLOBAL: join(dir, ".git", "fixture-global-config"),
      GIT_CONFIG_NOSYSTEM: "1",
      GIT_TERMINAL_PROMPT: "0",
      KIT_AIRGAP: "1",
      KIT_AUDIT_ANCHOR: "0",
      KIT_NO_DOWNLOAD: "1",
      KIT_NO_UPDATE_CHECK: "1",
      KIT_NON_INTERACTIVE: "1",
      KIT_READ_ONLY: "1",
    },
  );
  assert.ok(result.stdout, result.stderr);
  const report: VerifyPull = JSON.parse(result.stdout);
  return { exitCode: result.exitCode, report };
}

function selected(drift: LockfileDrift | undefined, range: Range): LockfileDrift {
  assert.ok(drift);
  assert.equal(drift.base, range.base);
  assert.equal(drift.head, range.head);
  assert.equal(drift.intent?.kind, "root-override");
  assert.equal(drift.intent?.name, "alpha");
  return drift;
}

it("warns about exactly 44 unrelated slots in the committed npm override change", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0", unrelated: UNRELATED.length });
  write(dir, "package.json", "{}");
  write(dir, "package-lock.json", "{}");
  write(dir, WORKFLOW, "working copy content\n");
  write(dir, ".npmrc", "legacy-peer-deps=true\n");

  const { exitCode, report } = await verify(dir, range);
  assert.equal(exitCode, 0);
  const drift = selected(report.lockfileDrift, range);
  assert.equal(drift.status, "warning");
  assert.deepEqual(drift.counts, { target: 1, transitive: 0, shared: 0, unrelated: 44 });
  assert.ok(drift.changes);
  const slots = drift.changes.filter(({ item }) => item === "slot");
  assert.deepEqual(
    slots.filter(({ scope }) => scope === "target").map(({ path }) => path),
    [ALPHA],
  );
  assert.deepEqual(
    slots
      .filter(({ scope, change }) => scope === "unrelated" && change === "added")
      .map(({ path }) => path)
      .sort(),
    UNRELATED.map((name) => `node_modules/${name}`).sort(),
  );
  assert.ok(
    drift.changes.some(
      (row) =>
        row.item === "edge" && row.path === "node_modules/sibling" && row.scope === "unrelated",
    ),
  );

  const ordinary = await verify(dir, range, false);
  assert.equal(ordinary.exitCode, 0);
  assert.equal(ordinary.report.coverage?.lockfileDependencies, "not-inspected");
  assert.equal(Object.hasOwn(ordinary.report, "lockfileDrift"), false);
});

it("verifies a committed npm override change limited to the intended slot", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0" });
  const { exitCode, report } = await verify(dir, range);
  assert.equal(exitCode, 0);
  const drift = selected(report.lockfileDrift, range);
  assert.equal(drift.status, "verified");
  assert.deepEqual(drift.counts, { target: 1, transitive: 0, shared: 0, unrelated: 0 });
  assert.ok(drift.changes);
  assert.deepEqual(
    drift.changes.filter(({ item }) => item === "slot").map(({ path, scope }) => [path, scope]),
    [[ALPHA, "target"]],
  );
});

it("reports conflicting committed CI install profiles as unverified", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0", ambiguousCi: true });
  const { exitCode, report } = await verify(dir, range);
  assert.equal(exitCode, 1);
  assert.equal(report.lockfileDrift?.status, "unverified");
  assert.equal(report.lockfileDrift.base, range.base);
  assert.equal(report.lockfileDrift.head, range.head);
});

it("masks credential-shaped Git paths in CI evidence while retaining install settings", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0" });
  const token = "ghp_" + "q".repeat(36);
  write(dir, `.github/workflows/${token}.yml`, workflow(false));
  commit(dir);
  const { exitCode, report } = await verify(dir, { ...range, head: git(dir, "rev-parse", "HEAD") });
  assert.equal(exitCode, 0);
  const serialized = JSON.stringify(report.lockfileDrift);
  assert.ok(!serialized.includes(token));
  assert.match(serialized, /\[REDACTED\]/);
  assert.match(serialized, /ignore-scripts/);
});

it("returns unverified for a requested commit that cannot be resolved", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0" });
  const { exitCode, report } = await verify(dir, { ...range, base: "0".repeat(range.base.length) });
  assert.equal(exitCode, 1);
  assert.equal(report.lockfileDrift?.status, "unverified");
});

it("verifies a regenerated candidate scoped to the intended committed override", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0", unrelated: UNRELATED.length });
  const regenerated = regeneratedRevision(dir, range, { alpha: "2.0.0" });
  assert.notEqual(regenerated, range.head);

  const { exitCode, report } = await verify(dir, range, true, ["--regenerated", regenerated]);
  assert.equal(exitCode, 0);
  const drift = selected(report.lockfileDrift, range);
  assert.equal(drift.status, "warning");
  assert.equal(drift.counts?.unrelated, 44);
  assert.equal(drift.regeneration?.scope, "disposable-worktree");
  assert.equal(drift.regeneration?.status, "verified");
  assert.equal(drift.regeneration?.revision, regenerated);
  assert.deepEqual(drift.regeneration?.argv.slice(0, 7), [
    "npm",
    "install",
    "--package-lock-only",
    "--ignore-scripts",
    "--offline",
    "--no-audit",
    "--no-fund",
  ]);
});

it("refuses a regenerated commit with the same manifest and target plus an unrelated slot", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0", unrelated: UNRELATED.length });
  const regenerated = regeneratedRevision(dir, range, { alpha: "2.0.0", unrelated: 1 });
  assert.notEqual(regenerated, range.head);

  const { exitCode, report } = await verify(dir, range, true, [`--regenerated=${regenerated}`]);
  assert.equal(exitCode, 1);
  const drift = selected(report.lockfileDrift, range);
  assert.equal(drift.status, "unverified");
  assert.equal(drift.reason, "regeneration-unverified");
  assert.equal(drift.regeneration?.status, "unverified");
  assert.equal(drift.regeneration?.revision, undefined);
});

it("refuses missing or duplicate regenerated commit arguments", async (t) => {
  const { dir, range } = fixture(t, { alpha: "2.0.0" });
  for (const flags of [
    ["--regenerated"],
    ["--regenerated", range.head, `--regenerated=${range.head}`],
  ]) {
    const { exitCode, report } = await verify(dir, range, true, flags);
    assert.equal(exitCode, 1);
    assert.equal(report.lockfileDrift?.status, "unverified");
    assert.equal(report.lockfileDrift?.reason, "invalid-lockfile-drift-arguments");
  }
});
