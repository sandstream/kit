import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cmdSecurityScanBuild, skippedLine } from "./security-scan-build.js";
import { runCli } from "../cli-run.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

async function runScan(
  dir: string,
  includeTests = false,
): Promise<{ ok: boolean; output: string }> {
  const originalCwd = process.cwd();
  const originalArgs = process.argv;
  const originalLog = console.log;
  const originalError = console.error;
  const output: string[] = [];
  try {
    process.chdir(dir);
    process.argv = [
      "node",
      "kit",
      "security",
      "scan-build",
      ...(includeTests ? ["--include-tests"] : []),
    ];
    console.log = (...args: unknown[]) => void output.push(args.join(" "));
    console.error = (...args: unknown[]) => void output.push(args.join(" "));
    return { ok: await cmdSecurityScanBuild(), output: output.join("\n") };
  } finally {
    process.chdir(originalCwd);
    process.argv = originalArgs;
    console.log = originalLog;
    console.error = originalError;
  }
}

describe("kit security scan-build", () => {
  it("excludes test artifact findings and incomplete test maps", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cmd-"));
    try {
      mkdirSync(join(dir, "dist"));
      writeFileSync(join(dir, "dist", "broken.test.js.map"), "{");
      writeFileSync(
        join(dir, "dist", "safe.spec.mjs.map"),
        JSON.stringify({ sourcesContent: ["sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123"] }),
      );
      const result = await runScan(dir);
      assert.equal(result.ok, true);
      assert.doesNotMatch(result.output, /incomplete|stripe-key/);
      const included = await runScan(dir, true);
      assert.equal(included.ok, false);
      assert.match(included.output, /incomplete/);
      assert.match(included.output, /stripe-key/);
    } finally {
      rmTemp(dir);
    }
  });
  it("fails an incomplete scan without claiming no matches", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cmd-"));
    try {
      mkdirSync(join(dir, "dist"));
      writeFileSync(join(dir, "dist", "broken.js.map"), "{");
      const result = await runScan(dir);
      assert.equal(result.ok, false);
      assert.match(result.output, /scan-build: incomplete/);
      assert.match(result.output, /dist\/broken\.js\.map/);
      assert.doesNotMatch(result.output, /no matches/);
    } finally {
      rmTemp(dir);
    }
  });

  it("reports known findings when another artifact cannot be scanned", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cmd-"));
    try {
      mkdirSync(join(dir, "dist"));
      writeFileSync(join(dir, "dist", "broken.js.map"), "{");
      writeFileSync(join(dir, "dist", "leak.js"), "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123");
      writeFileSync(
        join(dir, "dist", "app.asar"),
        Buffer.concat([Buffer.alloc(8), Buffer.from("sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123")]),
      );
      const result = await runScan(dir);
      assert.equal(result.ok, false);
      assert.match(result.output, /scan-build: incomplete/);
      assert.match(result.output, /dist\/broken\.js\.map/);
      assert.match(result.output, /dist\/leak\.js/);
      assert.match(result.output, /line 1 stripe-key/);
      assert.match(result.output, /dist\/app\.asar.*byte 8 stripe-key/);
      assert.doesNotMatch(result.output, /no matches/);
    } finally {
      rmTemp(dir);
    }
  });

  it("reports no matches when a complete scan is clean", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cmd-"));
    try {
      mkdirSync(join(dir, "dist"));
      writeFileSync(join(dir, "dist", "safe.js"), "export const value = 1;");
      const result = await runScan(dir);
      assert.equal(result.ok, true);
      assert.match(result.output, /scan-build: no matches/);
      assert.doesNotMatch(result.output, /incomplete/);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("skippedLine", () => {
  it("is null when every file was read", () => {
    assert.equal(skippedLine({}), null);
  });

  it("counts and names the unread types, most frequent first, at most eight", () => {
    assert.equal(
      skippedLine({ ".png": 3, ".node": 1, ".dmg": 1 }),
      "Not read: 5 file(s) by type (.png ×3, .dmg ×1, .node ×1). A credential inside them is not covered.",
    );
    const many = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`.e${i}`, 1]));
    assert.match(skippedLine(many) ?? "", /, 2 more type\(s\)\)/);
  });

  it("the green line is followed by what was not read", async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cmd-"));
    t.after(() => rmTemp(dir));
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "main.js"), "ok\n");
    writeFileSync(join(dir, "dist", "setup.exe"), "binary");
    const { ok, output } = await runScan(dir);
    assert.equal(ok, true);
    assert.match(output, /Not read: 1 file\(s\) by type \(\.exe ×1\)/);
  });
});

function cliFixture(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-scan-build-cli-"));
  t.after(() => rmTemp(dir));
  return dir;
}

function buildOutput(dir: string, name: string, content = "export const value = 1;"): void {
  const output = join(dir, name);
  mkdirSync(output);
  writeFileSync(join(output, "bundle.js"), content);
}

function runPublicScan(dir: string, ...paths: string[]) {
  return runCli(["security", "scan-build", ...paths], dir, {
    KIT_AIRGAP: "1",
    KIT_NO_DOWNLOAD: "1",
    KIT_NON_INTERACTIVE: "1",
    KIT_NO_UPDATE_CHECK: "1",
    KIT_READ_ONLY: "1",
  });
}

const explicitTargets = [
  {
    target: "fixtures/requested-output",
    name: /fixtures[\\/]requested-output/,
    reason: /does not exist|doesn't exist|not found|missing|absent|could not be read/i,
    file: false,
  },
  {
    target: "selected-file.txt",
    name: /selected-file\.txt/,
    reason: /not a directory|expected (?:a )?directory|non-directory/i,
    file: true,
  },
];

for (const { target, name, reason, file } of explicitTargets) {
  for (const companion of [false, true]) {
    const caseName = file ? "a file" : "missing";
    const suffix = companion ? " beside a clean output directory" : "";
    it("fails when an explicitly selected build directory is " + caseName + suffix, async (t) => {
      const dir = cliFixture(t);
      if (file) writeFileSync(join(dir, target), "ordinary fixture");
      if (companion) buildOutput(dir, "published");
      const run = await runPublicScan(dir, target, ...(companion ? ["published"] : []));
      assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
      assert.match(run.stderr, /scan-build: incomplete/);
      assert.match(run.stderr, name);
      assert.match(run.stderr, reason);
      assert.doesNotMatch(run.stdout, /no matches/);
    });
  }
}

it("allows an implicit build scan when no default outputs exist without claiming coverage", async (t) => {
  const dir = cliFixture(t);
  const run = await runPublicScan(dir);
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /no default build directories found|nothing was scanned/i);
  assert.doesNotMatch(run.stdout, /no matches/);
  assert.doesNotMatch(run.stderr, /incomplete/);
});

it("passes a scan of a valid explicitly selected build directory", async (t) => {
  const dir = cliFixture(t);
  buildOutput(dir, "published");
  const run = await runPublicScan(dir, "published");
  assert.equal(run.exitCode, 0, run.stdout + run.stderr);
  assert.match(run.stdout, /scan-build: no matches/);
  assert.doesNotMatch(run.stderr, /incomplete/);
});

it("retains a finding from a selected build beside a missing directory", async (t) => {
  const dir = cliFixture(t);
  const fakeKey = "sk_" + "live_AbCdEfGhIjKlMnOpQrStUvWxYz123";
  buildOutput(dir, "published", fakeKey);
  const run = await runPublicScan(dir, "published", "fixtures/requested-output");
  assert.notEqual(run.exitCode, 0, run.stdout + run.stderr);
  assert.match(run.stderr, /scan-build: incomplete/);
  assert.match(run.stderr, /fixtures[\\/]requested-output/);
  assert.match(run.stderr, /published\/bundle\.js/);
  assert.match(run.stderr, /line 1 stripe-key/);
  assert.doesNotMatch(run.stdout, /no matches/);
});
