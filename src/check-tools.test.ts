import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkTools, type CheckToolsOptions, type ToolStatus } from "./check-tools.js";
import { checkRunToJsonChecks, type CheckRunResult } from "./check-run.js";

describe("checkTools", () => {
  it("returns ok for a tool installed on PATH with 'latest' requirement", async () => {
    // node is always available in the test environment
    const results = await checkTools({ node: "latest" });

    assert.equal(results.length, 1);
    assert.equal(results[0].name, "node");
    assert.equal(results[0].required, "latest");
    assert.equal(results[0].ok, true);
    assert.ok(results[0].installed !== null, "node should report a version");
  });

  it("returns not ok for a tool that does not exist", async () => {
    const results = await checkTools({ "definitely-not-a-real-tool-xyz": "1.0" });

    assert.equal(results.length, 1);
    assert.equal(results[0].ok, false);
    assert.equal(results[0].installed, null);
  });

  it("checks multiple tools and returns individual results", async () => {
    const results = await checkTools({
      node: "latest",
      "nonexistent-tool-abc": "1.0",
    });

    assert.equal(results.length, 2);
    const nodeResult = results.find((r) => r.name === "node")!;
    const missingResult = results.find((r) => r.name === "nonexistent-tool-abc")!;

    assert.equal(nodeResult.ok, true);
    assert.equal(missingResult.ok, false);
    assert.equal(missingResult.installed, null);
  });

  it("returns ok when installed version matches required prefix", async () => {
    // node version starts with a number, check against major version prefix
    const nodeResults = await checkTools({ node: "latest" });
    const nodeVersion = nodeResults[0].installed;
    assert.ok(nodeVersion !== null, "need node version for this test");

    // Extract major version (e.g., "22" from "22.1.0")
    const major = nodeVersion!.split(".")[0];

    const results = await checkTools({ node: major });
    assert.equal(results[0].ok, true);
  });

  it("returns not ok when installed version does not match required prefix", async () => {
    // Use an impossibly high version number that no installed node could match
    const results = await checkTools({ node: "999" });
    assert.equal(results[0].ok, false);
    assert.ok(results[0].installed !== null, "node should still show installed version");
  });

  it("returns empty array for empty tool config", async () => {
    const results = await checkTools({});
    assert.deepEqual(results, []);
  });

  it("detects a tool via the resolver when it is not on PATH (mise-global case)", async () => {
    // A globally mise-installed tool isn't on PATH when mise isn't activated in the
    // shell, but resolveToolBin finds it via `mise which`. Stand in for that resolved
    // binary with the real node executable so the version read is deterministic.
    const results = await checkTools(
      { "mise-global-tool": "latest" },
      async () => process.execPath,
    );
    assert.equal(results[0].ok, true);
    assert.ok(results[0].installed !== null, "resolved tool should report a version");
  });

  it("reports not installed when the resolver finds nothing", async () => {
    const results = await checkTools({ "ghost-tool": "1.0" }, async () => null);
    assert.equal(results[0].ok, false);
    assert.equal(results[0].installed, null);
  });
});

/**
 * A `node` that prints `v22.23.5`, in `dir`. POSIX: a `/bin/sh` script. Windows: an npm-style
 * `.cmd` shim naming a JS entry, which `execFile` cannot start without a shell, so this also
 * proves the shim is read and its entry run under kit's own node (no shell).
 */
async function writeNodeStub(dir: string): Promise<void> {
  await mkdir(dir, { recursive: true });
  if (process.platform === "win32") {
    await writeFile(join(dir, "node-stub.js"), 'console.log("v22.23.5");\n');
    await writeFile(join(dir, "node.cmd"), '@"%~dp0\\node.exe"  "%~dp0\\node-stub.js" %*\r\n');
    return;
  }
  const stub = join(dir, "node");
  await writeFile(stub, "#!/bin/sh\necho v22.23.5\n");
  await chmod(stub, 0o755);
}

/** The JSON row `kit check` prints for each tool. */
function rows(tools: ToolStatus[]) {
  const run = {
    tools,
    services: [],
    secrets: { templateExists: null, keys: [] },
    skills: [],
    hooks: [],
    webSearch: null,
    deploy: [],
    security: [],
    tests: [],
    locks: [],
    upstream: [],
  } as unknown as CheckRunResult;
  return checkRunToJsonChecks(run).filter((r) => r.category === "tools");
}

let base: string;
let project: string;
let stubDir: string;
const noResolver = async () => null;

before(async () => {
  base = await mkdtemp(join(tmpdir(), "kit-tools-row-"));
  project = join(base, "project");
  stubDir = join(base, "bin");
  await mkdir(project, { recursive: true });
  await writeNodeStub(stubDir);
});

after(async () => {
  await rm(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

/** No mise at all, and a PATH holding only `dirs` (no `which`, no `where`). */
const noMise = (...dirs: string[]): CheckToolsOptions => ({
  cwd: project,
  env: { PATH: dirs.join(process.platform === "win32" ? ";" : ":") },
  miseCurrent: async () => null,
});

describe("checkTools without mise: the PATH answers (Windows runner, no `which`/`where`)", () => {
  it("a node stub on PATH and no mise: present with its version, and a warning", async () => {
    const [t] = await checkTools({ node: "latest" }, noResolver, undefined, noMise(stubDir));
    assert.equal(t.installed, "22.23.5");
    assert.equal(t.ok, true);
    assert.equal(
      t.unmanaged,
      "node 22.23.5 found on PATH, not managed by mise; the pin is not enforced",
    );
    const [row] = rows([t]);
    assert.equal(row.status, "warn");
    assert.doesNotMatch(row.detail, /not installed/);
    assert.match(row.detail, /22\.23\.5 found on PATH, not managed by mise/);
  });

  it("a PATH version that does not satisfy the pin fails, as a mise mismatch does", async () => {
    const [t] = await checkTools({ node: "26" }, noResolver, undefined, noMise(stubDir));
    assert.equal(t.installed, "22.23.5");
    assert.equal(t.ok, false);
    const [row] = rows([t]);
    assert.equal(t.unmanaged, undefined);
    assert.equal(row.status, "fail");
    assert.equal(row.detail, "installed 22.23.5");
  });

  it("neither mise nor PATH has the tool: not installed", async () => {
    const empty = join(base, "empty");
    await mkdir(empty, { recursive: true });
    const [t] = await checkTools({ node: "latest" }, noResolver, undefined, noMise(empty));
    assert.equal(t.installed, null);
    assert.equal(t.ok, false);
    assert.equal(t.unmanaged, undefined);
    const [row] = rows([t]);
    assert.equal(row.status, "fail");
    assert.equal(row.detail, "not installed");
  });
});

describe("checkTools: what the PATH fallback never does, and what mise keeps", () => {
  it("a binary inside the project is never run, from PATH or from the resolver", async () => {
    const planted = join(project, "node_modules", ".bin");
    await writeNodeStub(planted);
    const [t] = await checkTools({ node: "latest" }, noResolver, undefined, noMise(planted));
    assert.equal(t.installed, null);
    const [r] = await checkTools(
      { node: "latest" },
      async () => join(planted, process.platform === "win32" ? "node.cmd" : "node"),
      undefined,
      noMise(),
    );
    assert.equal(r.installed, null);
  });

  it("a backend-prefixed declaration reads the version of its executable on PATH", async () => {
    const [t] = await checkTools({ "npm:node": "latest" }, noResolver, undefined, noMise(stubDir));
    assert.equal(t.installed, "22.23.5");
    assert.equal(t.ok, true);
  });

  it("mise present and managing the tool: unchanged (pass, no warning)", async () => {
    const misePath = join(base, ".local", "share", "mise", "installs", "node", "26.1.0", "bin");
    const [t] = await checkTools({ node: "26" }, async () => join(misePath, "node"), undefined, {
      cwd: project,
      env: { PATH: stubDir },
      miseCurrent: async (tool) => (tool === "node" ? "26.1.0" : null),
    });
    assert.equal(t.installed, "26.1.0");
    assert.equal(t.ok, true);
    assert.equal(t.unmanaged, undefined);
    const [row] = rows([t]);
    assert.equal(row.status, "pass");
    assert.equal(row.detail, "installed 26.1.0");
  });
});
