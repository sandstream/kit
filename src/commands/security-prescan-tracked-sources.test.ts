import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import type { PrescanReport } from "../security-prescan.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const RULE = "tracked-secret-files";
const tracked = [".env.local", "config/fixture key.pem"];
const excluded = ".env.example";
const untracked = "untracked.key";
const content = "# Inert test fixture.\n";

it("preserves tracked-file evidence in prescan JSON and the saved JSONL", async (t) => {
  const fixture = mkdtempSync(join(tmpdir(), "kit-prescan-tracked-sources-"));
  t.after(() => rmTemp(fixture));
  const root = realpathSync(fixture);
  const repo = join(root, "repo");
  const home = join(root, "home");
  mkdirSync(join(repo, "config"), { recursive: true });
  mkdirSync(home);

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
  const gitEnv = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^GIT_/i.test(key)),
  );
  const git = (...args: string[]) =>
    execFileSync("git", args, {
      cwd: repo,
      env: {
        ...gitEnv,
        ...env,
        GIT_CONFIG_GLOBAL: join(home, "gitconfig"),
        GIT_CONFIG_NOSYSTEM: "1",
      },
    });
  git("init", "-q", "--template=");
  for (const name of [...tracked, excluded, untracked]) {
    writeFileSync(join(repo, name), content);
  }
  git("add", "-f", "--", ...tracked, excluded);
  unlinkSync(join(repo, "config/fixture key.pem"));

  const run = await runCli(
    ["security", "prescan", repo, "--only=" + RULE, "--format=json"],
    repo,
    env,
  );
  assert.equal(run.exitCode, 1, run.stdout + run.stderr);
  const report = JSON.parse(run.stdout) as PrescanReport;
  assert.equal(report.repoCount, 1);
  assert.equal(report.findings.length, 1);
  const finding = report.findings[0];
  assert.ok(finding);
  assert.equal(finding.category, RULE);
  assert.equal(finding.builtinCheck, RULE);
  assert.equal(finding.severity, "critical");
  assert.equal(finding.hasFindings, true);
  assert.deepEqual(
    finding.findingSources,
    tracked.map((file) => ({
      severity: "critical",
      evidence: { status: "missing", reported: [{ file, pattern: RULE }] },
    })),
  );
  assert.doesNotMatch(finding.detail, /\.env\.example|untracked\.key|Inert test fixture/);

  assert.ok(report.reportPath);
  const saved = readFileSync(report.reportPath, "utf8")
    .trimEnd()
    .split(/\r?\n/)
    .map((line) => JSON.parse(line));
  assert.deepEqual(saved, report.findings);
});
