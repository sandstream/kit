import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import {
  fakeNpmAudit,
  initNpmAuditTarget,
  npmPath,
} from "./check-security-cwd-fixture.test-support.js";
import type { JsonCheckOutput } from "./cli-checks-shared.js";
import { runCli } from "./cli-run.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("reports a declared child npm audit as unavailable under the root's air gap", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-ci-projects-"));
  t.after(() => rmTemp(root));
  const child = join(root, "frontend");
  const bin = join(root, "bin");
  const witness = join(root, "npm-started");
  mkdirSync(child);
  mkdirSync(bin);
  initNpmAuditTarget(child);
  writeFileSync(
    join(root, ".kit.toml"),
    'version = 1\n[projects]\npaths = ["frontend"]\n[air_gap]\nenabled = true\n',
  );
  writeFileSync(join(child, ".kit.toml"), "version = 1\n[air_gap]\nenabled = false\n");
  fakeNpmAudit(
    bin,
    child,
    ': > "$KIT_TEST_NPM_WITNESS"',
    'require("node:fs").writeFileSync(process.env.KIT_TEST_NPM_WITNESS, "");',
  );

  const result = await runCli(["ci", "--json", "--no-auto-install"], root, {
    PATH: npmPath(bin),
    KIT_TEST_NPM_WITNESS: witness,
    KIT_AIRGAP: "0",
    KIT_CI_LENIENT: "0",
    KIT_CI_STRICT: "0",
    KIT_ADVISORIES: "0",
    KIT_AUDIT_ANCHOR: "0",
    KIT_BUMBLEBEE: "0",
    KIT_GUARDDOG: "0",
    KIT_NO_DOWNLOAD: "1",
    KIT_NO_UPDATE_CHECK: "1",
  });
  assert.ok(result.stdout.startsWith("{"), result.stderr);
  const report = JSON.parse(result.stdout) as JsonCheckOutput;
  const audit = report.checks.find((row) => row.name === "npm audit [frontend]");
  assert.ok(audit, "Expected CI to audit the declared child project");
  assert.equal(audit.status, "fail");
  assert.equal(audit.didNotRun, true);
  assert.equal(audit.evidenceStatus, "unavailable");
  assert.match(audit.detail, /air-gap/i);
  assert.equal(result.exitCode, 1, result.stdout + result.stderr);
  assert.equal(existsSync(witness), false);
});
