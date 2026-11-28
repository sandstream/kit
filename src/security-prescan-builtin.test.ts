import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import fs from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { builtinRepoScope, observeBuiltinPrescanCheck } from "./security-prescan-builtin.js";
import { runPrescan } from "./security-prescan.js";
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

  unlinkSync(workflows);
  mkdirSync(workflows);
  const unconfigured = await observeBuiltinPrescanCheck(repo, "workflow-drift");
  assert.equal(unconfigured.covered, true);
  assert.equal(unconfigured.rows[0]?.category, "workflow-drift");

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

  writeFileSync(path, Buffer.concat([Buffer.from(completeGitignore), Buffer.from([0x0a, 0xff])]));
  const malformed = await observeBuiltinPrescanCheck(repo, "gitignore-holes");
  assert.equal(malformed.covered, false);
  assert.equal(malformed.rows[0]?.category, "prescan-check-coverage");
  assert.equal(malformed.rows[0]?.evidenceStatus, "malformed");

  writeFileSync(path, completeGitignore);
  assert.deepEqual(await observeBuiltinPrescanCheck(repo, "gitignore-holes"), {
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
