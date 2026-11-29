import assert from "node:assert/strict";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import type { FindingSeverity } from "./reported-source-evidence.js";
import { builtinRepoScope, observeBuiltinPrescanCheck } from "./security-prescan-builtin.js";
import {
  diffReports,
  loadReport,
  runPrescan,
  type PrescanCheck,
  type PrescanFinding,
} from "./security-prescan.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { exec } from "./utils/exec.js";

const completeGitignore = [
  ".env",
  ".env.local",
  ".env.*.local",
  ".env.*.backup",
  "*.prod-backup",
  "*.pem",
  "id_rsa",
  ".kit/elevation.json",
].join("\n");

function fixture(t: TestContext): string {
  const repo = mkdtempSync(join(tmpdir(), "kit-prescan-builtin-"));
  t.after(() => rmTemp(repo));
  return repo;
}

async function git(repo: string, ...args: string[]): Promise<void> {
  await exec("git", ["-C", repo, ...args]);
}

function assertReportedSources(
  row: PrescanFinding | undefined,
  sources: { file: string; pattern: string; severity?: FindingSeverity }[],
) {
  assert.ok(row);
  assert.equal(row.hasFindings, true);
  assert.equal(row.expectedReportedFindingCount, sources.length);
  assert.deepEqual(
    row.findingSources,
    sources.map(({ file, pattern, severity }) => ({
      ...(severity && { severity }),
      evidence: { status: "missing", reported: [{ file, pattern }] },
    })),
  );
}

it("requires an applicable and readable workflow directory for coverage", async (t) => {
  const repo = fixture(t);
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "workflow-drift"), {
    covered: false,
    rows: [],
  });

  const workflows = join(repo, ".github", "workflows");
  mkdirSync(join(repo, ".github"));
  writeFileSync(workflows, "fixture");
  const unavailable = await observeBuiltinPrescanCheck(repo, "workflow-drift");
  assert.equal(unavailable.covered, false);
  assert.equal(unavailable.rows[0]?.builtinCheck, "workflow-drift");
  assert.equal(unavailable.rows[0]?.evidenceStatus, "unsupported");
  assert.equal(unavailable.rows[0]?.findingSources, undefined);

  unlinkSync(workflows);
  mkdirSync(workflows);
  const unconfigured = await observeBuiltinPrescanCheck(repo, "workflow-drift");
  assert.equal(unconfigured.covered, true);
  assert.equal(unconfigured.rows[0]?.category, "workflow-drift");
  assertReportedSources(unconfigured.rows[0], [
    { file: ".github/workflows", pattern: "workflow-drift", severity: "low" },
  ]);

  writeFileSync(join(workflows, "security.yml"), "name: Fixture\n");
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "workflow-drift"), {
    covered: true,
    rows: [],
  });
});

it("refuses workflow coverage when an ancestor is replaced while inspecting the leaf", async (t) => {
  const repo = fixture(t);
  const parent = join(repo, ".github");
  const workflows = join(parent, "workflows");
  const file = join(workflows, "kit-security.yml");
  mkdirSync(workflows, { recursive: true });
  const lstat = fs.lstat;
  let replaced = false;
  const probe = t.mock.method(fs, "lstat", async (...args: Parameters<typeof lstat>) => {
    if (args[0] === file && !replaced) {
      renameSync(parent, join(repo, "original-directory"));
      mkdirSync(workflows, { recursive: true });
      writeFileSync(file, "name: Fixture\n");
      replaced = true;
    }
    return lstat(...args);
  });
  syncBuiltinESMExports();
  try {
    const report = await observeBuiltinPrescanCheck(repo, "workflow-drift");
    assert.equal(replaced, true);
    assert.equal(report.covered, false);
    assert.equal(report.rows[0]?.evidenceStatus, "unavailable");
  } finally {
    probe.mock.restore();
    syncBuiltinESMExports();
  }
});

it("distinguishes an absent or complete gitignore from malformed bytes", async (t) => {
  const repo = fixture(t);
  const path = join(repo, ".gitignore");
  const absent = await observeBuiltinPrescanCheck(repo, "gitignore-holes");
  assert.equal(absent.covered, true);
  assert.equal(absent.rows[0]?.category, "gitignore-missing");
  assert.equal(absent.rows[0]?.builtinCheck, "gitignore-holes");
  assertReportedSources(absent.rows[0], [
    { file: ".gitignore", pattern: "gitignore-missing", severity: "high" },
  ]);

  writeFileSync(path, Buffer.concat([Buffer.from(completeGitignore), Buffer.from([0x0a, 0xff])]));
  const malformed = await observeBuiltinPrescanCheck(repo, "gitignore-holes");
  assert.equal(malformed.covered, false);
  assert.equal(malformed.rows[0]?.category, "prescan-check-coverage");
  assert.equal(malformed.rows[0]?.evidenceStatus, "malformed");
  assert.equal(malformed.rows[0]?.findingSources, undefined);

  writeFileSync(path, completeGitignore);
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "gitignore-holes"), {
    covered: true,
    rows: [],
  });
});

it("reports separate source labels for the exact omitted gitignore patterns", async (t) => {
  const repo = fixture(t);
  const missing = ["*.pem", ".kit/elevation.json"];
  const remaining = completeGitignore.split("\n").filter((line) => !missing.includes(line));
  writeFileSync(join(repo, ".gitignore"), remaining.join("\n"));
  const holes = await observeBuiltinPrescanCheck(repo, "gitignore-holes");
  assert.equal(holes.covered, true);
  assert.equal(holes.rows[0]?.category, "gitignore-holes");
  assertReportedSources(
    holes.rows[0],
    missing.map((pattern) => ({ file: ".gitignore", pattern, severity: "medium" })),
  );
});

it("requires a regular configuration file before reporting an audit gap", async (t) => {
  const repo = fixture(t);
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "audit-gap"), {
    covered: false,
    rows: [],
  });

  const config = join(repo, ".kit.toml");
  mkdirSync(config);
  const unsupported = await observeBuiltinPrescanCheck(repo, "audit-gap");
  assert.equal(unsupported.covered, false);
  assert.equal(unsupported.rows[0]?.evidenceStatus, "unsupported");
  assert.equal(unsupported.rows[0]?.findingSources, undefined);

  renameSync(config, join(repo, "directory-fixture"));
  writeFileSync(config, "version = 1\n[governance.audit]\nenabled = true\n");
  const gap = await observeBuiltinPrescanCheck(repo, "audit-gap");
  assert.equal(gap.covered, true);
  assert.equal(gap.rows[0]?.category, "audit-gap");
  assert.equal(gap.rows[0]?.builtinCheck, "audit-gap");
  assert.equal(gap.rows[0]?.severity, "info");
  assertReportedSources(gap.rows[0], [{ file: ".kit-audit.jsonl", pattern: "audit-gap" }]);

  writeFileSync(join(repo, ".kit-audit.jsonl"), "");
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "audit-gap"), {
    covered: true,
    rows: [],
  });
});

it("reads unquoted, NUL-separated tracked names and omits documentation fixtures", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  await git(repo, "config", "--local", "core.quotePath", "true");
  mkdirSync(join(repo, "config"));
  const names = ["config keys.pem", "café.pem", "config/keys.pem"];
  if (process.platform !== "win32") names.push("line\nbreak.key");
  const paths = [...names, ".env.example"];
  for (const path of paths) writeFileSync(join(repo, path), "inert fixture");
  await git(repo, "add", "-f", "--", ...paths);

  const observed = await observeBuiltinPrescanCheck(repo, "tracked-secret-files");
  assert.equal(observed.covered, true);
  assert.equal(observed.rows.length, 1);
  const [row] = observed.rows;
  assert.equal(row.severity, "critical");
  assert.equal(row.builtinCheck, "tracked-secret-files");
  assert.equal(row.hasFindings, true);
  assert.equal(row.expectedReportedFindingCount, names.length);
  assert.ok(row.detail.startsWith(names.length + " tracked file(s)"));
  const display = row.detail.normalize("NFC");
  for (const name of names) assert.ok(display.includes(name.replace("\n", " ")), display);
  assert.doesNotMatch(display, /\.env\.example|[\r\n]/);
  const pattern = "tracked-secret-files";
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => ({
      ...evidence,
      reported: evidence.reported?.map((label) => ({
        ...label,
        ...(label.file !== undefined && { file: label.file.normalize("NFC") }),
      })),
    })),
    names.sort().map((file) => ({
      status: "missing",
      reported: [file.includes("\n") ? { pattern } : { file, pattern }],
    })),
  );
});

it("cannot credit coverage from a tracked-file check whose Git index fails to read", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  assert.match((await builtinRepoScope(repo)) ?? "", /^[0-9a-f]{64}$/);
  writeFileSync(join(repo, ".git", "index"), "invalid Git index data");

  const failed = await observeBuiltinPrescanCheck(repo, "tracked-secret-files");
  assert.equal(failed.covered, false);
  assert.equal(failed.rows[0]?.category, "prescan-check-coverage");
  assert.equal(failed.rows[0]?.evidenceStatus, "unavailable");

  const report = await runPrescan({
    root: repo,
    onlyChecks: ["tracked-secret-files"],
    persist: false,
  });
  assert.equal(report.repoCount, 1);
  assert.equal(report.builtinChecks, undefined);
});

it("does not relabel a tracked path that starts with UTF-8 BOM bytes", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  const unusual = "\uFEFFconfig";
  mkdirSync(join(repo, unusual));
  writeFileSync(join(repo, unusual, "fixture.key"), "inert fixture");
  await git(repo, "add", "-f", "--", unusual + "/fixture.key");

  const report = await observeBuiltinPrescanCheck(repo, "tracked-secret-files");
  assert.equal(report.covered, true);
  assert.deepEqual(report.rows[0]?.findingSources, [
    {
      severity: "critical",
      evidence: { status: "missing", reported: [{ pattern: "tracked-secret-files" }] },
    },
  ]);
});

it("reads the checkout index even when a caller supplies a different Git index", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  writeFileSync(join(repo, "fixture.key"), "inert fixture");
  await git(repo, "add", "-f", "--", "fixture.key");
  const previous = process.env.GIT_INDEX_FILE;
  try {
    process.env.GIT_INDEX_FILE = join(repo, "unrelated-index");
    const report = await observeBuiltinPrescanCheck(repo, "tracked-secret-files");
    assert.equal(report.covered, true);
    assert.match(report.rows[0]?.detail ?? "", /fixture\.key/);
  } finally {
    if (previous === undefined) delete process.env.GIT_INDEX_FILE;
    else process.env.GIT_INDEX_FILE = previous;
  }
});

it("keeps scope across a remediation and changes it when the Git directory is replaced", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  const initial = await builtinRepoScope(repo);
  assert.match(initial ?? "", /^[0-9a-f]{64}$/);

  writeFileSync(join(repo, ".gitignore"), completeGitignore);
  await git(repo, "add", "-f", "--", ".gitignore");
  assert.equal(await builtinRepoScope(repo), initial);

  renameSync(join(repo, ".git"), join(repo, "old-git"));
  await git(repo, "init", "-q", "--template=");
  const replacement = await builtinRepoScope(repo);
  assert.match(replacement ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(replacement, initial);
});

it("binds a worktree marker to the Git directory it names", async (t) => {
  const repo = fixture(t);
  const gitdir = join(repo, "git-metadata");
  mkdirSync(gitdir);
  writeFileSync(join(repo, ".git"), "gitdir: git-metadata\n");
  const scope = await builtinRepoScope(repo);
  assert.match(scope ?? "", /^[0-9a-f]{64}$/);
  renameSync(gitdir, join(repo, "old-metadata"));
  mkdirSync(gitdir);
  const replacement = await builtinRepoScope(repo);
  assert.match(replacement ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(replacement, scope);
});

it("keeps plugin rows separate from a built-in observation with the same category", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  mkdirSync(join(repo, ".github", "workflows"), { recursive: true });
  const original = await observeBuiltinPrescanCheck(repo, "workflow-drift");
  const report = await runPrescan({
    root: repo,
    deep: true,
    onlyChecks: ["workflow-drift"],
    extraChecks: [
      {
        name: "workflow-drift",
        scope: "per-repo",
        tier: "deep",
        run: async () => original.rows,
      },
    ],
    persist: false,
  });
  assert.equal(report.findings.length, 2);
  assert.equal(report.findings[0]?.builtinCheck, "workflow-drift");
  assert.equal(report.findings[1]?.builtinCheck, undefined);
  assert.equal(report.builtinChecks?.length, 1);
});

function coverageFixtures(repo: string, timestamp: string) {
  const coverageOnly: PrescanFinding = {
    timestamp,
    repo,
    category: "fixture-coverage",
    severity: "info",
    detail: "Fixture coverage only",
    evidenceStatus: "complete-empty",
    findingSources: [],
    expectedReportedFindingCount: 0,
  };
  const legacy: PrescanFinding = {
    timestamp,
    repo,
    category: "fixture-legacy",
    severity: "medium",
    detail: "Legacy finding",
  };
  const positive: PrescanFinding = {
    ...legacy,
    category: "fixture",
    detail: "Observed fixture finding",
    hasFindings: true,
    evidenceStatus: "complete-empty",
    findingSources: [
      {
        evidence: {
          status: "located",
          locations: [{ file: ".github/workflows/security.yml", line: 1, pattern: "fixture-rule" }],
        },
      },
    ],
    expectedReportedFindingCount: 1,
  };
  const { hasFindings: _hasFindings, ...sourceOnly } = positive;
  const locatedWithoutFlag = { ...sourceOnly, detail: "Observed source without finding flag" };
  const flagged: PrescanFinding = {
    ...positive,
    detail: "Observed source with a previously recorded conflict",
    evidenceStatus: "complete",
    evidenceConflict: "complete-empty-with-findings",
  };
  const positives = [positive, locatedWithoutFlag, flagged];
  return { coverageOnly, legacy, positives };
}

it("preserves live and saved positives while withholding contradictory coverage", async (t) => {
  const repo = fixture(t);
  await git(repo, "init", "-q", "--template=");
  const workflows = join(repo, ".github", "workflows");
  mkdirSync(workflows, { recursive: true });

  t.mock.timers.enable({ apis: ["Date"], now: new Date("2026-11-28T12:00:00.000Z") });
  const options = { root: repo, deep: true, onlyChecks: ["workflow-drift", "fixture"] };
  const baseline = await runPrescan({ ...options, persist: false });
  assert.equal(baseline.findings[0]?.category, "workflow-drift");
  assert.equal(baseline.builtinChecks?.length, 1);

  t.mock.timers.tick(1000);
  writeFileSync(join(workflows, "security.yml"), "name: Fixture\n");
  const { coverageOnly, legacy, positives } = coverageFixtures(repo, new Date().toISOString());
  const extra: PrescanCheck = {
    name: "fixture",
    scope: "global",
    tier: "default",
    run: async () => [coverageOnly, legacy],
  };
  const clean = await runPrescan({ ...options, extraChecks: [extra], persist: false });
  assert.equal(clean.readGap, undefined);
  assert.equal(clean.builtinChecks?.length, 1);
  assert.deepEqual(clean.findings, [coverageOnly, legacy]);
  assert.deepEqual(diffReports(baseline, clean).removed, baseline.findings);

  const live = await runPrescan({
    ...options,
    outDir: join(repo, "results"),
    extraChecks: [{ ...extra, run: async () => [...positives, coverageOnly, legacy] }],
  });
  const expected = [
    ...positives.map((row) => ({
      ...row,
      evidenceStatus: "partial",
      evidenceConflict: "complete-empty-with-findings",
    })),
    coverageOnly,
    legacy,
  ];
  assert.ok(live.reportPath);
  assert.equal(live.readGap, "partial");
  assert.equal(live.builtinChecks, undefined);
  assert.equal(live.coveragePath, undefined);
  assert.deepEqual(live.findings, expected);
  assert.deepEqual(
    readFileSync(live.reportPath, "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line)),
    expected,
  );
  const saved = await loadReport(live.reportPath);
  assert.equal(saved.readGap, "partial");
  assert.equal(saved.builtinChecks, undefined);
  assert.deepEqual(saved.findings, expected);

  const diff = diffReports(baseline, live);
  assert.deepEqual(diffReports(baseline, saved), diff);
  assert.deepEqual(diff.removed, []);
  assert.deepEqual(diff.unverified, baseline.findings);
  assert.deepEqual(diff.added, expected);
  assert.deepEqual(diff.reportGaps, [{ report: "latest", status: "partial" }]);
});
