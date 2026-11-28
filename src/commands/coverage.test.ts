import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ciCoverageEvidence, cmdCoverage } from "./coverage.js";
import { runGhaAudit } from "../gha-audit.js";
import { runCiAudit } from "../ci-audit.js";
import { buildCoverageReport } from "../coverage/coverage.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

let dir: string;
let cwd0: string;
let argv0: string[];
let logs: string[];
let origLog: typeof console.log;
let origErr: typeof console.error;
let exitCode0: typeof process.exitCode;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "kit-coverage-cmd-"));
  cwd0 = process.cwd();
  process.chdir(dir);
  argv0 = process.argv;
  exitCode0 = process.exitCode;
  logs = [];
  origLog = console.log;
  origErr = console.error;
  console.log = (...a: unknown[]) => void logs.push(a.join(" "));
  console.error = (...a: unknown[]) => void logs.push(a.join(" "));
});

afterEach(() => {
  process.chdir(cwd0);
  process.argv = argv0;
  process.exitCode = exitCode0;
  console.log = origLog;
  console.error = origErr;
  rmTemp(dir);
});

const setArgs = (...flags: string[]): void => {
  process.argv = ["node", "kit", "coverage", ...flags];
};
const out = (): string => logs.join("\n");

describe("kit coverage — registry-driven standards", () => {
  it("--list-standards enumerates all five, marked on by default", async () => {
    setArgs("--list-standards");
    assert.equal(await cmdCoverage(), true);
    const text = out();
    for (const key of ["asvs", "llm-top10", "ssdf", "agentic-top10", "mcp-top10"]) {
      assert.match(text, new RegExp(key), `lists ${key}`);
    }
    assert.match(text, /on /); // no toggle ⇒ enabled
  });

  it("--standard=agentic-top10 renders the OWASP Agentic map (ASI01)", async () => {
    setArgs("--standard=agentic-top10");
    assert.equal(await cmdCoverage(), true);
    const text = out();
    assert.match(text, /Agentic Applications/);
    assert.match(text, /ASI01/);
    assert.match(text, /evidence map, not a compliance attestation/i);
  });

  it("--standard=mcp-top10 --json emits a structured MCP report", async () => {
    setArgs("--standard=mcp-top10", "--json");
    assert.equal(await cmdCoverage(), true);
    const report = JSON.parse(out());
    assert.equal(report.key, "mcp-top10");
    assert.equal(report.summary.total, 10);
  });

  it("--standard=all --json keys the output by every enabled standard", async () => {
    setArgs("--standard=all", "--json");
    assert.equal(await cmdCoverage(), true);
    const obj = JSON.parse(out());
    for (const key of ["asvs", "llm-top10", "ssdf", "agentic-top10", "mcp-top10"]) {
      assert.ok(key in obj, `all-report includes ${key}`);
    }
  });

  it("an unknown --standard fails and lists the valid keys", async () => {
    setArgs("--standard=bogus");
    assert.equal(await cmdCoverage(), false);
    assert.match(out(), /unknown --standard 'bogus'/);
    assert.match(out(), /agentic-top10/);
  });

  it("[coverage].standards toggles a standard off → selecting it fails", async () => {
    writeFileSync(join(dir, ".kit.toml"), `[coverage]\nstandards = ["asvs"]\n`, "utf-8");
    setArgs("--standard=mcp-top10");
    assert.equal(await cmdCoverage(), false);
    assert.match(out(), /disabled in \[coverage\]\.standards/);
  });

  it("[coverage].standards toggle → --list-standards marks the excluded ones off", async () => {
    writeFileSync(join(dir, ".kit.toml"), `[coverage]\nstandards = ["asvs"]\n`, "utf-8");
    setArgs("--list-standards");
    assert.equal(await cmdCoverage(), true);
    // strip ANSI so the on/off tag matches regardless of color codes
    const text = out().replace(/\x1B\[[0-9;]*m/g, "");
    // asvs on, mcp-top10 off
    assert.match(text, /on\s+asvs/);
    assert.match(text, /off\s+mcp-top10/);
  });
});

describe("CI lint evidence for ASVS V14.1.1", () => {
  const workflow =
    "on: push\npermissions: read-all\njobs:\n  fixture:\n    runs-on: ubuntu-latest\n    steps:\n";

  function asvsCiEvidence() {
    const check = ciCoverageEvidence(runGhaAudit(dir), runCiAudit(dir));
    const report = buildCoverageReport([check]);
    return report.sections
      .flatMap(({ entries }) => entries)
      .find(({ requirement }) => requirement.id === "V14.1.1")?.evidence;
  }

  it("requires an actual workflow before confirming CI coverage", () => {
    assert.equal(asvsCiEvidence(), "unrun");
    const workflows = join(dir, ".github", "workflows");
    mkdirSync(workflows, { recursive: true });
    assert.equal(asvsCiEvidence(), "unrun");
    const file = join(workflows, "build.yml");
    writeFileSync(file, "\n");
    assert.equal(runGhaAudit(dir)[0]?.evidenceStatus, "unavailable");
    assert.equal(asvsCiEvidence(), "unrun");
    writeFileSync(file, workflow + "      - run: echo ok\n");
    assert.equal(asvsCiEvidence(), "verified");
  });

  const emptyCiDocuments = [
    ["empty GitLab file", ".gitlab-ci.yml", ""],
    ["whitespace Bitbucket file", "bitbucket-pipelines.yml", " \t\r\n"],
    ["comment-only GitHub workflow", ".github/workflows/build.yml", "# No pipeline\r\n"],
    ["empty GitLab mapping", ".gitlab-ci.yml", "---\n{ # No jobs\n}\n...\n"],
    ["null Bitbucket document", "bitbucket-pipelines.yml", "--- null # No pipeline\n"],
  ] as const;
  for (const [label, file, content] of emptyCiDocuments) {
    it(`cannot verify CI coverage from a ${label}`, () => {
      mkdirSync(join(dir, ".github", "workflows"), { recursive: true });
      writeFileSync(join(dir, file), content);
      const check = ciCoverageEvidence(runGhaAudit(dir), runCiAudit(dir));
      assert.equal(check.evidenceStatus, "unavailable");
      assert.equal(check.didNotRun, true);
      assert.equal(asvsCiEvidence(), "unrun");
    });
  }

  it("preserves clean GitLab coverage and invalidates it when GitHub reports a finding", () => {
    writeFileSync(join(dir, ".gitlab-ci.yml"), "build:\n  script: echo ok\n");
    assert.equal(asvsCiEvidence(), "verified");
    const workflows = join(dir, ".github", "workflows");
    mkdirSync(workflows, { recursive: true });
    writeFileSync(join(workflows, "build.yml"), workflow + "      - uses: actions/checkout@v4\n");
    assert.equal(asvsCiEvidence(), "unrun");
  });

  it("gives an incomplete workflow audit priority over other clean CI evidence", () => {
    writeFileSync(join(dir, ".gitlab-ci.yml"), "build:\n  script: echo ok\n");
    const github = join(dir, ".github");
    mkdirSync(github);
    writeFileSync(join(github, "workflows"), "not a directory\n");
    const check = ciCoverageEvidence(runGhaAudit(dir), runCiAudit(dir));
    assert.equal(check.didNotRun, true);
    assert.equal(asvsCiEvidence(), "unrun");
  });

  it("gives an unread Bitbucket file priority over clean GitHub evidence", () => {
    const workflows = join(dir, ".github", "workflows");
    mkdirSync(workflows, { recursive: true });
    writeFileSync(join(workflows, "build.yml"), workflow + "      - run: echo ok\n");
    mkdirSync(join(dir, "bitbucket-pipelines.yml"));
    const check = ciCoverageEvidence(runGhaAudit(dir), runCiAudit(dir));
    assert.equal(check.evidenceStatus, "unavailable");
    assert.equal(asvsCiEvidence(), "unrun");
  });
});
