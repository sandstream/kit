/**
 * Split out of cli.test.ts: the config-free and self-audit tests spawn the CLI and are among its slowest tests. Kept in one file,
 * cli.test.js ran serially for about a minute alone and timed out at 180 s under CI's parallel load.
 */
import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile, access } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { runCli } from "./cli-run.test-support.js";
import type { JsonCheckOutput } from "./cli-checks-shared.js";

// Regressions from running kit on third-party / vendor repos: `kit scan` must not
// require (or create) a .kit.toml, and `kit init --no-setup` must actually stop
// after config instead of running the full setup pipeline.
describe("vendor-repo safety: config-free scan + honored --no-setup", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "kit-cfgfree-"));
    await writeFile(join(dir, "package.json"), '{"name":"t","dependencies":{}}', "utf-8");
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  it("kit scan runs without a .kit.toml and never creates one", async () => {
    const result = await runCli(["scan"], dir);
    // The regression: a missing config used to ENOENT into "Create a .kit.toml".
    // (Assertion is timeout-safe: that error fires at config-load, before scanners.)
    assert.ok(
      !result.stdout.includes("Create a .kit.toml") &&
        !result.stderr.includes("Create a .kit.toml"),
      `scan must not demand config; got: ${result.stdout}\n${result.stderr}`,
    );
    await assert.rejects(access(join(dir, ".kit.toml")), "scan must not write a .kit.toml");
  });

  it("kit init --no-setup generates config then stops (no install/login/secrets)", async () => {
    const result = await runCli(["init", "--no-setup", "--non-interactive"], dir);
    await access(join(dir, ".kit.toml")); // init's job: the config IS created
    assert.ok(
      /Setup skipped/.test(result.stdout),
      `expected 'Setup skipped'; got: ${result.stdout}`,
    );
  });

  // Project-agnostic commands must not require (or create) a .kit.toml either.
  for (const args of [["supply-chain"], ["sentinel", "status"], ["verify-provenance"]]) {
    it(`kit ${args.join(" ")} runs without a .kit.toml`, async () => {
      const result = await runCli(args, dir);
      assert.ok(
        !result.stdout.includes("Create a .kit.toml") &&
          !result.stderr.includes("Create a .kit.toml"),
        `${args[0]} must not demand config; got: ${result.stdout}\n${result.stderr}`,
      );
      await assert.rejects(access(join(dir, ".kit.toml")), `${args[0]} must not write a .kit.toml`);
    });
  }
});

// self-audit reads kit's whole tree. On a loaded CI runner it has come within 2 s of
// runCli's 30 s default, and timed out on main twice (2026-12-07, 2026-12-08).
const SELF_AUDIT_TIMEOUT_MS = 90_000;

describe("kit self-audit (clean tree, machine output)", () => {
  let dir: string;
  beforeEach(async () => {
    dir = await mkdtemp(join(tmpdir(), "kit-selfaudit-"));
  });
  afterEach(async () => {
    await rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  });

  it("--json carries the sources in its advisory group without changing the verdict", async () => {
    const result = await runCli(["self-audit", "--json"], dir, {}, SELF_AUDIT_TIMEOUT_MS);
    assert.equal(result.exitCode, 0, `expected exit 0; stderr: ${result.stderr}`);
    const out = JSON.parse(result.stdout) as JsonCheckOutput;
    assert.equal(out.ok, true);
    assert.equal(out.summary.failed, 0);
    const toolchain = out.checks.filter((ch) => ch.category === "self-audit/toolchain-pin");
    assert.equal(toolchain.length, 1);
    const [row] = toolchain;
    assert.ok(row);
    assert.equal(row.severity, "low");
    const expected = Number(/^\d+/.exec(row.detail)?.[0]);
    assert.ok(expected > 0 && expected <= (out.summary.advisories ?? 0));
    assert.equal(row.findingSources?.length, expected);
    assert.equal(row.rule?.id, "CWE-426");
    for (const { evidence } of row.findingSources ?? []) {
      assert.equal(evidence.status, "located");
      assert.equal(evidence.locations[0].pattern, "R10-toolchain-pin");
    }
  });

  it("--fail-on-warning exits 0 on the clean tree (advisories never gate)", async () => {
    const result = await runCli(
      ["self-audit", "--fail-on-warning"],
      dir,
      {},
      SELF_AUDIT_TIMEOUT_MS,
    );
    assert.equal(
      result.exitCode,
      0,
      `--fail-on-warning must pass on kit's clean tree; stdout: ${result.stdout}\nstderr: ${result.stderr}`,
    );
  });
});
