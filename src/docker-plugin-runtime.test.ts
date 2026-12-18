import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { compareApkVersions } from "./utils/apk-version.js";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");

async function sourceFiles(dir: string): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = resolve(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await sourceFiles(path)));
    else if (entry.name.endsWith(".ts")) files.push(path);
  }
  return files;
}

describe("Docker plugin runtime", () => {
  it("uses one pinned Node base for the builder, production dependencies, and runtime", async () => {
    const dockerfile = await readFile(resolve(repoRoot, "Dockerfile"), "utf-8");
    const fromLines = dockerfile.split("\n").filter((line) => line.startsWith("FROM "));

    assert.equal(fromLines.length, 4);
    assert.match(fromLines[0], /^FROM node:26-alpine3\.\d+@sha256:[a-f0-9]{64} AS node-base$/);
    assert.deepEqual(fromLines.slice(1), [
      "FROM node-base AS builder",
      "FROM node-base AS prod-deps",
      "FROM node-base AS runtime",
    ]);
  });

  it("retains every executable and asset required by triage-gated plugin installs", async () => {
    const dockerfile = await readFile(resolve(repoRoot, "Dockerfile"), "utf-8");
    const builder = dockerfile.slice(0, dockerfile.lastIndexOf("FROM node-base AS runtime"));
    const runtime = dockerfile.slice(dockerfile.lastIndexOf("FROM node-base AS runtime"));

    assert.match(builder, /COPY skills \.\/skills/);
    assert.match(runtime, /apk add[^\n\\]*(?:\\\n[^\n]*)*\bbash\b/);
    assert.match(runtime, /apk add[^\n\\]*(?:\\\n[^\n]*)*\bpython3\b/);
    assert.match(runtime, /npm\s+install\s+-g\s+npm@11\.21\.1\s+--ignore-scripts/);
    assert.match(runtime, /npm\s+cache\s+clean\s+--force/);
    assert.match(runtime, /COPY --from=builder[^\n]*\/build\/skills\s+\.\/skills/);
    assert.doesNotMatch(runtime, /COPY --from=[^\n]*--chown=kit:kit/);
    assert.doesNotMatch(runtime, /chown\s+kit:kit\s+\/app/);
    assert.match(runtime, /mkdir\s+-p\s+\/workspace\s+&&\s+chown\s+kit:kit\s+\/workspace/);
    assert.match(runtime, /WORKDIR \/workspace/);
  });

  it("ships every script asset read by production code in npm and Docker", async () => {
    const assets = new Set<string>();
    for (const file of await sourceFiles(resolve(repoRoot, "src"))) {
      if (file.endsWith(".test.ts")) continue;
      const source = await readFile(file, "utf8");
      for (const match of source.matchAll(/new URL\(["'](?:\.\.\/)+scripts\/([^"']+)["']/g)) {
        assets.add(`scripts/${match[1]}`);
      }
    }
    assert.deepEqual([...assets].sort(), [
      "scripts/chatgpt-web-wizard.sh",
      "scripts/windows-private-acl.ps1",
    ]);

    const pkg = JSON.parse(await readFile(resolve(repoRoot, "package.json"), "utf8")) as {
      files: string[];
    };
    for (const asset of assets)
      assert.ok(pkg.files.includes(asset), `${asset} missing from npm files`);

    const dockerfile = await readFile(resolve(repoRoot, "Dockerfile"), "utf8");
    const runtime = dockerfile.slice(dockerfile.lastIndexOf("FROM node-base AS runtime"));
    for (const asset of assets) {
      assert.ok(
        runtime.includes(`COPY --from=builder /build/${asset} ./${asset}`),
        `${asset} must be copied into the runtime image`,
      );
    }
    assert.doesNotMatch(runtime, /COPY --from=builder[^\n]*\/build\/scripts\s+\.\/scripts/);
    assert.doesNotMatch(runtime, /verify-suite\.sh/);
  });
});

it("invalidates a cached runtime layer with vulnerable OpenSSL, BusyBox or SQLite packages", async () => {
  const dockerfile = await readFile(resolve(repoRoot, "Dockerfile"), "utf-8");
  const runtime = dockerfile.slice(dockerfile.lastIndexOf("FROM node-base AS runtime"));
  const apkCommand = runtime.match(/^RUN apk add --no-cache --upgrade \\[\s\S]*?(?=\n {4}&&)/m);

  assert.ok(apkCommand);
  const floors = new Map(
    Array.from(apkCommand[0].matchAll(/'([\w-]+)>=(.+?)'/g), ([, name, version]) => [
      name,
      version,
    ]),
  );
  const fixes = {
    busybox: "1.37.0-r33",
    "busybox-binsh": "1.37.0-r33",
    libcrypto3: "3.5.10-r0",
    libssl3: "3.5.10-r0",
    ssl_client: "1.37.0-r33",
    "sqlite-libs": "3.54.1-r1",
  };
  for (const [name, fixed] of Object.entries(fixes)) {
    const floor = floors.get(name);
    assert.ok(floor, `${name} is missing from apk add`);
    const order = compareApkVersions(floor, fixed);
    assert.ok(order !== null && order >= 0, `${name} must be ${fixed} or later`);
  }
});

/**
 * MR-1: the runtime stage used to copy the BUILDER's node_modules, which is `npm ci` with
 * devDependencies. The published CLI image therefore shipped typescript, eslint and
 * esbuild: 170 packages, 93.6MB, none of them reachable at runtime, in a 460MB image whose
 * own header claimed "~100MB". kit has three runtime dependencies.
 */
describe("Docker runtime ships production dependencies only (MR-1)", () => {
  const runtimeStage = async (): Promise<{ dockerfile: string; runtime: string }> => {
    const dockerfile = await readFile(resolve(repoRoot, "Dockerfile"), "utf-8");
    return {
      dockerfile,
      runtime: dockerfile.slice(dockerfile.lastIndexOf("FROM node-base AS runtime")),
    };
  };

  it("resolves the runtime tree from the lockfile without devDependencies", async () => {
    const { dockerfile } = await runtimeStage();
    assert.match(dockerfile, /AS prod-deps/);
    assert.match(dockerfile, /RUN npm ci --omit=dev --ignore-scripts/);
  });

  it("never copies the builder's node_modules into the runtime image", async () => {
    const { runtime } = await runtimeStage();
    assert.match(runtime, /COPY --from=prod-deps[^\n]*\/deps\/node_modules\s+\.\/node_modules/);
    assert.doesNotMatch(
      runtime,
      /COPY --from=builder[^\n]*node_modules/,
      "the builder tree carries devDependencies; the runtime image must not inherit it",
    );
  });

  it("states a measured image size or says it is unmeasured, never an estimate", async () => {
    const { dockerfile } = await runtimeStage();
    const header = dockerfile.slice(0, dockerfile.indexOf("FROM "));
    assert.match(
      header,
      /Final image: Node 26 Alpine, (?:\d+MB \(arm64, `docker images`\)|size unmeasured)/,
    );
    assert.doesNotMatch(header, /Final image[^\n]*~/);
  });
});
