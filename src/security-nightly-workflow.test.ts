import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseJobs, type WorkflowJob } from "./gha-skip-gate.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const security = readFileSync(resolve(root, ".github", "workflows", "security.yml"), "utf8");
const jobs = parseJobs(security);

function job(id: string): WorkflowJob {
  const found = jobs.find((j) => j.id === id);
  assert.ok(found, `security.yml has no ${id} job`);
  return found;
}

/** The job's `permissions:` block, as `key: value` lines. */
function permissions(body: string): string[] {
  const block = /\n {4}permissions:\n((?: {6}[\w-]+:[^\n]*\n)+)/.exec(body);
  assert.ok(block, "the job must set its own permissions");
  return block[1]
    .trim()
    .split("\n")
    .map((l) => l.trim());
}

describe("nightly security run reports its failures", () => {
  it("has one issue job that waits for every job a scheduled run can run", () => {
    const alert = job("nightly-alert");
    // dast is `if: false`, so it never runs and has nothing to report.
    const expected = jobs.map((j) => j.id).filter((id) => id !== "nightly-alert" && id !== "dast");
    assert.deepEqual([...alert.needs].sort(), expected.sort());
  });

  it("runs on schedule and manual runs on main only, whatever the other jobs did", () => {
    const cond = job("nightly-alert").cond;
    assert.match(cond, /^always\(\) && /);
    assert.match(cond, /github\.event_name == 'schedule'/);
    assert.match(cond, /github\.event_name == 'workflow_dispatch'/);
    assert.match(cond, /github\.ref == 'refs\/heads\/main'/);
    assert.doesNotMatch(cond, /pull_request|merge_group/);
  });

  it("is the only job that may write issues, and may write nothing else", () => {
    assert.deepEqual(permissions(job("nightly-alert").body), ["contents: read", "issues: write"]);
    const top = security.slice(
      security.indexOf("\npermissions:"),
      security.indexOf("\nconcurrency:"),
    );
    assert.doesNotMatch(top, /issues:|write/);
    const writers = jobs.filter((j) => /\bissues:\s*write/.test(j.body)).map((j) => j.id);
    assert.deepEqual(writers, ["nightly-alert"]);
  });

  it("opens, updates and closes one labelled issue with the run and the failing jobs", () => {
    const body = job("nightly-alert").body;
    assert.match(body, /label=nightly-security/);
    assert.match(body, /NEEDS: \$\{\{ toJSON\(needs\) \}\}/);
    assert.match(
      body,
      /RUN_URL: \$\{\{ github\.server_url \}\}\/\$\{\{ github\.repository \}\}\/actions\/runs\/\$\{\{ github\.run_id \}\}/,
    );
    assert.match(body, /select\(\.value\.result == "failure" or \.value\.result == "cancelled"\)/);
    for (const verb of ["list", "create", "edit", "comment", "close"]) {
      assert.match(body, new RegExp(`gh issue ${verb} `), `gh issue ${verb} is missing`);
    }
    // Untrusted text reaches the shell through env only, never through an expression in run:.
    const run = body.slice(body.indexOf("run: |"));
    assert.doesNotMatch(run, /\$\{\{/);
  });
});

describe("nightly OSV scan of kit's own lockfiles", () => {
  it("runs the OSV gate after the build, nightly, and never optional", () => {
    const osv = job("osv-lockfiles");
    assert.equal(
      osv.cond,
      "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'",
    );
    const build = osv.body.indexOf("run: npm run build:prod");
    const gate = osv.body.indexOf("run: node scripts/osv-lockfile-gate.mjs");
    assert.ok(build >= 0 && gate > build, "the gate reads dist, so the build comes first");
    assert.doesNotMatch(osv.body, /continue-on-error/);
  });
});

describe("nightly Snyk scan of kit's own dependencies", () => {
  const snyk = job("snyk-nightly");

  it("runs nightly and by hand, never on a pull request, and never optional", () => {
    assert.equal(
      snyk.cond,
      "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'",
    );
    assert.doesNotMatch(snyk.body, /continue-on-error/);
  });

  it("is the only job that holds the token or runs Snyk", () => {
    const holders = jobs.filter((j) => /SNYK_TOKEN:|snyk\/actions/.test(j.body)).map((j) => j.id);
    assert.deepEqual(holders, ["snyk-nightly"]);
  });
});
