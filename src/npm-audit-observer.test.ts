import assert from "node:assert/strict";
import { once } from "node:events";
import { existsSync, realpathSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { it, type TestContext } from "node:test";
import { gunzipSync } from "node:zlib";
import { prepareNpmAuditObservation } from "./npm-audit-observation.js";
import { npmAuditArgs, readNpmAuditReport } from "./npm-audit-report.js";
import { readNpmAuditScope, verifyNpmExecutionScope } from "./npm-audit-scope.js";
import { execFileNoThrow } from "./utils/execFileNoThrow.js";

function findNpmCli(): string | undefined {
  const bin = dirname(process.execPath);
  const npmBin = ["node_modules", "npm", "bin", "npm-cli.js"];
  const candidates = [
    process.env.npm_execpath,
    join(bin, ...npmBin),
    join(bin, "..", "lib", ...npmBin),
    join(bin, "npm"),
  ];
  for (const candidate of candidates) {
    if (!candidate || !existsSync(candidate)) continue;
    const path = realpathSync(candidate);
    if (basename(path) === "npm-cli.js") return path;
  }
}

async function writeProject(root: string, registry: string) {
  const workspacePath = "packages/fixture-workspace";
  const manifest = {
    name: "kit-audit-observer-fixture",
    version: "1.0.0",
    workspaces: ["packages/*"],
    dependencies: { "fixture-root-leaf": "1.0.0" },
  };
  const workspace = {
    name: "fixture-workspace",
    version: "1.0.0",
    dependencies: { "fixture-shared-leaf": "2.0.0" },
  };
  const leaf = (name: string, version: string) => ({
    version,
    resolved: `${registry}${name}/-/${name}-${version}.tgz`,
  });
  const shared = leaf("fixture-shared-leaf", "2.0.0");
  const lock = {
    name: manifest.name,
    version: manifest.version,
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": manifest,
      "node_modules/fixture-root-leaf": leaf("fixture-root-leaf", "1.0.0"),
      "node_modules/fixture-workspace": { resolved: workspacePath, link: true },
      [workspacePath]: workspace,
      [`${workspacePath}/node_modules/fixture-shared-leaf`]: shared,
      "node_modules/fixture-shared-leaf": { ...shared, extraneous: true },
    },
  };
  await mkdir(join(root, workspacePath), { recursive: true });
  await Promise.all([
    writeFile(join(root, "package.json"), JSON.stringify(manifest)),
    writeFile(join(root, "package-lock.json"), JSON.stringify(lock)),
    writeFile(join(root, workspacePath, "package.json"), JSON.stringify(workspace)),
  ]);
}

async function startRegistry(t: TestContext) {
  const requests: unknown[] = [];
  const server = createServer(async (request, response) => {
    if (request.method !== "POST" || request.url !== "/-/npm/v1/security/advisories/bulk") {
      response.writeHead(404).end();
      return;
    }
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk as Buffer);
      const encoded = Buffer.concat(chunks);
      const body = request.headers["content-encoding"] === "gzip" ? gunzipSync(encoded) : encoded;
      requests.push(JSON.parse(body.toString("utf8")) as unknown);
      response.writeHead(200, { "content-type": "application/json", "cache-control": "no-store" });
      response.end("{}");
    } catch {
      response.writeHead(400).end();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    const closed = once(server, "close");
    server.close();
    server.closeAllConnections();
    await closed;
  });
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  return { registry: `http://127.0.0.1:${address.port}/`, requests };
}

async function nativeAuditFixture(t: TestContext) {
  const cli = findNpmCli();
  if (!cli) {
    t.skip("Native npm CLI is unavailable");
    return;
  }
  const versionPath = join(dirname(dirname(cli)), "package.json");
  const { version } = JSON.parse(await readFile(versionPath, "utf8")) as { version: string };
  if (!/^(10|11)\./.test(version)) {
    t.skip(`Native npm ${version} falls outside the observer's supported versions`);
    return;
  }
  const root = await mkdtemp(join(tmpdir(), "kit-npm-observer-"));
  t.after(() => rm(root, { recursive: true, force: true, maxRetries: 3 }));
  const { registry, requests } = await startRegistry(t);
  await Promise.all([
    writeProject(root, registry),
    writeFile(join(root, "user.npmrc"), ""),
    writeFile(join(root, "global.npmrc"), ""),
  ]);
  const scope = readNpmAuditScope(root);
  assert.ok(!("status" in scope));
  assert.equal(scope.unverified, 0);
  const args = [
    cli,
    ...npmAuditArgs("high"),
    `--registry=${registry}`,
    `--userconfig=${join(root, "user.npmrc")}`,
    `--globalconfig=${join(root, "global.npmrc")}`,
    `--cache=${join(root, "cache")}`,
    "--fetch-retries=0",
    "--fetch-timeout=5000",
    "--logs-max=0",
    "--ignore-scripts",
    "--no-update-notifier",
  ];
  return async (overrides: NodeJS.ProcessEnv = {}) => {
    const { env, nonce } = prepareNpmAuditObservation({
      PATH: dirname(process.execPath),
      SystemRoot: process.env.SystemRoot,
      ...overrides,
    });
    const start = requests.length;
    const execution = await execFileNoThrow(process.execPath, args, {
      cwd: root,
      env,
      timeout: 30_000,
    });
    assert.equal(execution.exitCode, 0, execution.stderr);
    const report = readNpmAuditReport(execution.stdout);
    assert.equal(report.inventory, 5);
    assert.equal(report.count, 0);
    return {
      gap: verifyNpmExecutionScope(root, scope, report.inventory, execution, nonce).gap,
      requests: requests.slice(start),
    };
  };
}

it("binds complete native npm coverage to the registry request and lockfile", async (t) => {
  const audit = await nativeAuditFixture(t);
  if (!audit) return;

  const result = await audit();
  assert.equal(result.gap, undefined);
  assert.equal(result.requests.length, 1);
  assert.deepEqual((result.requests[0] as Record<string, unknown>)["fixture-shared-leaf"], [
    "2.0.0",
  ]);
});

it("reports partial coverage when native npm returns an offline success without a query", async (t) => {
  const audit = await nativeAuditFixture(t);
  if (!audit) return;

  const result = await audit({ npm_config_offline: "true" });
  assert.deepEqual(result.gap, { status: "partial", reason: "npm audited in offline mode" });
  assert.deepEqual(result.requests, []);
});

it("reports partial workspace coverage even when npm sends the same package versions", async (t) => {
  const audit = await nativeAuditFixture(t);
  if (!audit) return;

  const full = await audit();
  assert.equal(full.gap, undefined);
  assert.equal(full.requests.length, 1);

  const selected = await audit({
    npm_config_workspace: "fixture-workspace",
    npm_config_include_workspace_root: "true",
  });
  assert.deepEqual(selected.requests, full.requests);
  assert.deepEqual(selected.gap, {
    status: "partial",
    reason: "npm audit skipped part of the lockfile inventory",
  });
});
