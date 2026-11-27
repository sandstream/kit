import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { runCheckGate } from "./check-run.js";
import { checkNpmAudit } from "./check-security.js";
import {
  fakeNpmAudit,
  initNpmAuditTarget,
  npmPath,
} from "./check-security-cwd-fixture.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

async function withNpmFixture<T>(cwd: string, bin: string, run: () => Promise<T>): Promise<T> {
  const env = {
    PATH: npmPath(bin),
    KIT_AIRGAP: "0",
    KIT_BUMBLEBEE: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_ADVISORIES: "0",
  };
  const previous = Object.entries(env).map(([key]) => [key, process.env[key]] as const);
  const priorCwd = process.cwd();
  process.chdir(cwd);
  Object.assign(process.env, env);
  try {
    return await run();
  } finally {
    process.chdir(priorCwd);
    for (const [key, value] of previous) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

it("refuses to start npm when the target declares an air gap", async () => {
  const caller = mkdtempSync(join(tmpdir(), "kit-npm-connected-"));
  const target = mkdtempSync(join(tmpdir(), "kit-npm-airgap-"));
  const bin = mkdtempSync(join(tmpdir(), "kit-npm-bin-"));
  try {
    initNpmAuditTarget(target);
    writeFileSync(join(caller, ".kit.toml"), "[air_gap]\nenabled = false\n");
    writeFileSync(join(target, ".kit.toml"), "[air_gap]\nenabled = true\n");
    fakeNpmAudit(
      bin,
      target,
      ": > .npm-started",
      "require('node:fs').writeFileSync('.npm-started', '');",
    );

    const result = await withNpmFixture(caller, bin, () => checkNpmAudit(target));
    assert.equal(result.status, "warn");
    assert.equal(result.didNotRun, true);
    assert.equal(result.evidenceStatus, "unavailable");
    assert.match(result.detail, /air-gap/i);
    assert.equal(existsSync(join(target, ".npm-started")), false);
    assert.equal(existsSync(join(caller, ".npm-started")), false);
  } finally {
    rmTemp(caller);
    rmTemp(target);
    rmTemp(bin);
  }
});

it("passes the effective root air gap to a connected child and keeps its npm coverage row", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-projects-airgap-"));
  try {
    const frontend = join(root, "frontend");
    const bin = join(root, "bin");
    mkdirSync(frontend);
    mkdirSync(bin);
    initNpmAuditTarget(frontend);
    writeFileSync(join(root, ".kit.toml"), "[air_gap]\nenabled = false\n");
    writeFileSync(join(frontend, ".kit.toml"), "[air_gap]\nenabled = false\n");
    fakeNpmAudit(
      bin,
      frontend,
      ": > .npm-started",
      "require('node:fs').writeFileSync('.npm-started', '');",
    );

    const run = await withNpmFixture(root, bin, () =>
      runCheckGate({
        cwd: root,
        config: { air_gap: { enabled: true }, projects: { paths: ["frontend"] } },
        categories: ["security"],
      }),
    );
    const row = run.security.find(({ name }) => name === "npm audit [frontend]");
    assert.equal(row?.status, "warn");
    assert.equal(row?.evidenceStatus, "unavailable");
    assert.equal(row?.didNotRun, true);
    assert.match(row?.detail ?? "", /air-gap/i);
    assert.equal(existsSync(join(frontend, ".npm-started")), false);
  } finally {
    rmTemp(root);
  }
});
