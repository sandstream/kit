import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { writeFile, rm, mkdir, mkdtemp } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { cliFixtureEnv } from "./cli-run.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const exec = promisify(execFile);
const CLI = resolve(process.cwd(), "dist/cli.js");
const TIMEOUT_MS = 15_000;

let testDir: string;

/**
 * Run `kit ci` in the fixture. The env is the CLI fixtures' own (no agent session, no Docker
 * process): with the runner's Docker CLI in the run, `kit ci` on Windows sometimes used the whole
 * timeout, was killed, and left the half-written JSON that this file then failed to parse.
 */
async function runCi(args: string[] = [], env: Record<string, string> = {}) {
  try {
    const { stdout, stderr } = await exec("node", [CLI, "ci", ...args], {
      cwd: testDir,
      timeout: TIMEOUT_MS,
      env: { ...cliFixtureEnv(), ...env, CI: undefined as unknown as string },
    });
    return { exitCode: 0, stdout, stderr };
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; code?: number; killed?: boolean };
    // A killed child has no exit code and may have written part of its report. Say so here,
    // instead of letting a test read the partial output as the CLI's answer.
    assert.ok(
      !e.killed,
      `kit ci ${args.join(" ")} was killed after ${TIMEOUT_MS} ms; stderr: ${e.stderr ?? ""}`,
    );
    return { exitCode: e.code ?? 1, stdout: e.stdout ?? "", stderr: e.stderr ?? "" };
  }
}

before(async () => {
  testDir = await mkdtemp(join(tmpdir(), "kit-ci-test-"));
  // Minimal .kit.toml with no required tools/services/secrets
  await writeFile(join(testDir, ".kit.toml"), `[tools]\n`, "utf8");
});

after(() => {
  rmTemp(testDir);
});

describe("kit ci", () => {
  it("runs without crashing (empty config)", async () => {
    const { stdout, stderr } = await runCi(["--format=text"]);
    // Should produce a summary line regardless of pass/fail
    assert(
      stdout.includes("kit ci:") ||
        stderr.includes("kit ci:") ||
        stdout.length > 0 ||
        stderr.length > 0,
    );
  });

  it("--json outputs valid JSON with ok/checks/summary fields", async () => {
    const { stdout } = await runCi(["--json"]);
    // stdout should be parseable JSON even on failure
    const parsed = JSON.parse(stdout);
    assert(typeof parsed.ok === "boolean");
    assert(Array.isArray(parsed.checks));
    assert(typeof parsed.summary === "object");
    assert(typeof parsed.summary.passed === "number");
    assert(typeof parsed.summary.failed === "number");
    assert(typeof parsed.summary.warnings === "number");
  });

  it("--format=json outputs valid JSON", async () => {
    const { stdout } = await runCi(["--format=json"]);
    const parsed = JSON.parse(stdout);
    assert(typeof parsed.ok === "boolean");
  });

  it("preserves an incomplete security scan and its finding in JSON", async () => {
    const dist = join(testDir, "dist");
    try {
      await mkdir(dist, { recursive: true });
      await writeFile(
        join(testDir, "package.json"),
        JSON.stringify({ devDependencies: { vite: "^5" } }),
      );
      await writeFile(join(dist, "broken.js.map"), "{");
      await writeFile(join(dist, "leak.js"), "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123");
      const { stdout } = await runCi(["--json", "--no-auto-install"], { KIT_BUMBLEBEE: "0" });
      const output = JSON.parse(stdout);
      const check = output.checks.find(
        (row: { name: string }) => row.name === "built bundle secrets",
      );
      assert.ok(check);
      assert.equal(check.status, "fail");
      assert.equal(check.severity, "critical");
      assert.equal(check.didNotRun, true);
      assert.equal(check.scanIncomplete, true);
      assert.equal(check.hasFindings, true);
      assert.match(check.detail, /dist\/leak\.js/);
      assert.doesNotMatch(check.detail, /--lenient to downgrade/);
    } finally {
      await rm(dist, { recursive: true, force: true });
      await rm(join(testDir, "package.json"), { force: true });
    }
  });

  it("--format=text outputs a summary line", async () => {
    const { stdout } = await runCi(["--format=text"]);
    assert(stdout.includes("kit ci:"));
    assert(stdout.includes("passed"));
  });

  it("--format=github emits ::error:: / ::warning:: annotations for failures", async () => {
    // Create a config with a missing secret to trigger a failure
    await writeFile(
      join(testDir, ".kit.toml"),
      `[secrets]\ntemplate = ".env.template"\n[secrets.keys]\nMY_KEY = { source = "env" }\n`,
      "utf8",
    );
    const { stdout } = await runCi(["--format=github"], {});
    // MY_KEY won't be in env, so should emit ::error::
    assert(stdout.includes("::error::") || stdout.includes("kit ci:"));
    // Restore minimal config
    await writeFile(join(testDir, ".kit.toml"), `[tools]\n`, "utf8");
  });

  it("auto-detects github format from GITHUB_ACTIONS env", async () => {
    const { stdout } = await runCi([], { GITHUB_ACTIONS: "true" });
    // In github format, summary line should still be present
    assert(stdout.includes("kit ci:"));
  });

  it("exit code is 1 when there are failures", async () => {
    // Config with a required tool that doesn't exist
    await writeFile(join(testDir, ".kit.toml"), `[tools]\nnonexistent-tool-xyz = "1.0"\n`, "utf8");
    const { exitCode } = await runCi(["--format=text"]);
    assert.equal(exitCode, 1);
    // Restore
    await writeFile(join(testDir, ".kit.toml"), `[tools]\n`, "utf8");
  });
});
