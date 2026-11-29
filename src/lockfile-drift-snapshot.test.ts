import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { readLockfileDriftSnapshots } from "./lockfile-drift-snapshot.js";
import { commit, git, repo, write } from "./post-pull-audit.test-support.js";
import { fixture } from "./incoming-trust/npm-lock.test-support.js";
import { compareNpmLockDrift } from "./incoming-trust/npm-lock-drift.js";

function writeNpm(dir: string, path = "", workspace = false): void {
  const f = fixture();
  const manifest = workspace ? { ...f.manifest, workspaces: ["packages/*"] } : f.manifest;
  f.lock.packages[""] = manifest;
  const local = {
    name: "child",
    version: "1.0.0",
    dependencies: { alpha: "^1.0.0" },
    peerDependencies: { maybe: "1.0.0" },
    peerDependenciesMeta: { maybe: { optional: true } },
    os: ["linux", "darwin"],
    cpu: ["x64", "arm64"],
    libc: ["glibc"],
    engines: { node: ">=22" },
  };
  const file = (name: string) => (path ? `${path}/${name}` : name);
  if (workspace) {
    f.lock.packages["packages/child"] = local;
    f.lock.packages["node_modules/child"] = { link: true, resolved: "packages/child" };
    write(dir, file("packages/child/package.json"), JSON.stringify(local));
  }
  write(dir, file("package.json"), JSON.stringify(manifest));
  write(dir, file("package-lock.json"), JSON.stringify(f.lock));
}

it("reads exact base and head sources for the selected nested lock root without checkout reads", async (t) => {
  const dir = repo(t);
  const root = "project/inner";
  const workflow = ".github/workflows/build.yml";
  writeNpm(dir, root, true);
  write(dir, ".npmrc", "strict-peer-deps=true\n");
  write(dir, "project/.npmrc", "legacy-peer-deps=true\n");
  write(dir, `${root}/.npmrc`, "install-links=false\n");
  write(dir, workflow, "run: npm ci --ignore-scripts\n");
  write(dir, "project/.github/workflows/not-a-repository-workflow.yml", "ignored\n");
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  write(dir, workflow, "run: npm ci --legacy-peer-deps\n");
  commit(dir);
  const head = git(dir, "rev-parse", "HEAD");
  write(dir, `${root}/package-lock.json`, "invalid working-tree input\n");
  write(dir, workflow, "invalid working-tree workflow\n");

  const result = await readLockfileDriftSnapshots(join(dir, root), base, head, root);
  assert.equal(result.status, "read", JSON.stringify(result));
  const { before, after } = result;
  assert.equal(before.revision, base);
  assert.equal(after.revision, head);
  assert.equal(after.lockPath, `${root}/package-lock.json`);
  assert.equal(after.inventory.completeness.status, "complete");
  assert.deepEqual([...after.manifests.keys()], ["", "packages/child"]);
  assert.match(
    Buffer.from(after.manifests.get("packages/child")!).toString("utf8"),
    /"name":"child"/,
  );
  assert.deepEqual(before.workflows, [{ file: workflow, text: "run: npm ci --ignore-scripts\n" }]);
  assert.deepEqual(after.workflows, [{ file: workflow, text: "run: npm ci --legacy-peer-deps\n" }]);
  assert.deepEqual(after.npmrc, [
    { file: ".npmrc", text: "strict-peer-deps=true\n" },
    { file: "project/.npmrc", text: "legacy-peer-deps=true\n" },
    { file: `${root}/.npmrc`, text: "install-links=false\n" },
  ]);
});

const alphaIntent = { kind: "direct", owner: "", name: "alpha" } as const;

function commitLock(dir: string, data: ReturnType<typeof fixture>): string {
  write(dir, "package.json", JSON.stringify(data.manifest));
  write(dir, "package-lock.json", JSON.stringify(data.lock));
  commit(dir);
  return git(dir, "rev-parse", "HEAD");
}

it("binds unrelated record metadata while keeping canonical key reordering stable", async (t) => {
  const dir = repo(t);
  const f = fixture();
  const beta = "node_modules/beta";
  f.lock.packages[""].dependencies = { ...f.manifest.dependencies, beta: "1.0.0" };
  Object.assign(f.manifest.dependencies, { beta: "1.0.0" });
  f.lock.packages[beta] = {
    ...f.lock.packages["node_modules/alpha"],
    resolved: "https://registry.npmjs.org/beta/-/beta-1.0.0.tgz",
    os: ["linux"],
    scripts: { prepare: "echo fixture" },
  };
  const base = commitLock(dir, f);
  f.lock.packages[beta] = { ...f.lock.packages[beta], os: ["darwin"] };
  const edited = commitLock(dir, f);
  f.lock.packages[beta] = Object.fromEntries(Object.entries(f.lock.packages[beta]).reverse());
  const reordered = commitLock(dir, f);

  const versions = await readLockfileDriftSnapshots(dir, base, edited, "");
  assert.ok(versions.status === "read");
  const { before, after } = versions;
  assert.match(after.packageRecords.get(beta) ?? "", /^[0-9a-f]{64}$/);
  assert.notEqual(before.packageRecords.get(beta), after.packageRecords.get(beta));
  assert.notEqual(before.packageMetadata.get(beta), after.packageMetadata.get(beta));
  assert.deepEqual(
    compareNpmLockDrift(before.inventory, after.inventory, alphaIntent, { before, after }),
    {
      status: "observed",
      changes: [
        { item: "slot", path: beta, change: "changed", scope: "unrelated", fields: ["metadata"] },
      ],
    },
  );
  const equivalent = await readLockfileDriftSnapshots(dir, edited, reordered, "");
  assert.ok(equivalent.status === "read");
  assert.deepEqual(equivalent.before.packageRecords, equivalent.after.packageRecords);
  assert.deepEqual(equivalent.before.packageMetadata, equivalent.after.packageMetadata);
});

it("keeps an intended root declaration change as one graph edge", async (t) => {
  const dir = repo(t);
  const f = fixture();
  const base = commitLock(dir, f);
  f.manifest.dependencies.alpha = "~1.0.0";
  f.lock.packages[""].dependencies = f.manifest.dependencies;
  const head = commitLock(dir, f);
  const versions = await readLockfileDriftSnapshots(dir, base, head, "");
  assert.ok(versions.status === "read");
  const { before, after } = versions;
  assert.notEqual(before.packageRecords.get(""), after.packageRecords.get(""));
  assert.equal(before.packageMetadata.get(""), after.packageMetadata.get(""));
  const result = compareNpmLockDrift(before.inventory, after.inventory, alphaIntent, {
    before,
    after,
  });
  assert.ok(result.status === "observed");
  assert.deepEqual(
    result.changes.map(({ item, path, scope }) => [item, path, scope]),
    [["edge", "", "target"]],
  );
});

it("records v2 legacy dependencies and refuses a modern change with a stale legacy view", async (t) => {
  const dir = repo(t);
  const f = fixture();
  f.lock.lockfileVersion = 2;
  Object.assign(f.lock, { dependencies: { alpha: { version: "1.0.0" } } });
  const base = commitLock(dir, f);
  f.lock.packages["node_modules/alpha"].os = ["linux"];
  const head = commitLock(dir, f);
  const versions = await readLockfileDriftSnapshots(dir, base, head, "");
  assert.ok(versions.status === "read");
  const { before, after } = versions;
  assert.match(before.legacyDependencies ?? "", /^[0-9a-f]{64}$/);
  assert.equal(before.legacyDependencies, after.legacyDependencies);
  assert.deepEqual(
    compareNpmLockDrift(before.inventory, after.inventory, alphaIntent, { before, after }),
    {
      status: "unavailable",
      reason: "unverified-legacy-view",
    },
  );
});

for (const [label, field, value] of [
  ["dependencies", "dependencies", { alpha: "^2.0.0" }],
  ["identity", "name", "different"],
  ["peer metadata", "peerDependenciesMeta", { maybe: { optional: false } }],
  ["platform", "os", ["win32"]],
  ["engine", "engines", { node: ">=24" }],
] as const) {
  it(`requires the Git workspace's ${label} to agree with the lock record`, async (t) => {
    const dir = repo(t);
    writeNpm(dir, "", true);
    commit(dir);
    const base = git(dir, "rev-parse", "HEAD");
    const path = "packages/child/package.json";
    const manifest = JSON.parse(git(dir, "show", `HEAD:${path}`)) as Record<string, unknown>;
    write(dir, path, JSON.stringify({ ...manifest, [field]: value }));
    commit(dir);
    assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
      status: "unverified",
      reason: "workspace-mismatch",
    });
  });
}

it("discovers a workspace manifest missing from the lock and rejects workspace-specific npmrc", async (t) => {
  const dir = repo(t);
  writeNpm(dir, "", true);
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  write(dir, "packages/child/.npmrc", "install-links=true\n");
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "unsupported-npmrc",
  });
  write(dir, "packages/extra/package.json", '{"name":"extra","version":"1.0.0"}');
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "workspace-mismatch",
  });
});

it("distinguishes an absent install indicator from a contradictory recorded false", async (t) => {
  const dir = repo(t);
  writeNpm(dir, "", true);
  commit(dir);
  const workspace = "packages/child/package.json";
  const original = JSON.parse(git(dir, "show", `HEAD:${workspace}`)) as Record<string, unknown>;
  write(dir, workspace, JSON.stringify({ ...original, scripts: { install: "echo local" } }));
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  const result = await readLockfileDriftSnapshots(dir, base, base, "");
  assert.equal(result.status, "read");
  assert.equal(
    result.before.inventory.packages.find((pkg) => pkg.path === "packages/child")?.hasInstallScript,
    null,
  );

  const lock = JSON.parse(git(dir, "show", "HEAD:package-lock.json")) as ReturnType<
    typeof fixture
  >["lock"];
  lock.packages["packages/child"].hasInstallScript = false;
  write(dir, "package-lock.json", JSON.stringify(lock));
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "workspace-mismatch",
  });
});

it("refuses an unsupported lock version or a competing npm lockfile", async (t) => {
  const dir = repo(t);
  writeNpm(dir);
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  write(dir, "package-lock.json", '{"lockfileVersion":1}');
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "unsupported-lockfile",
  });
  write(dir, "npm-shrinkwrap.json", "{}");
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "ambiguous-lockfile",
  });
});

it("refuses Git links and submodules without depending on checkout symlink support", async (t) => {
  const dir = repo(t);
  writeNpm(dir);
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  const blob = git(dir, "rev-parse", "HEAD:package-lock.json");
  git(dir, "update-index", "--cacheinfo", `120000,${blob},package-lock.json`);
  git(dir, "commit", "-qm", "fixture link");
  const link = git(dir, "rev-parse", "HEAD");
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, link, ""), {
    status: "unverified",
    reason: "unsupported-path",
  });
  git(dir, "update-index", "--cacheinfo", `100644,${blob},package-lock.json`);
  git(dir, "update-index", "--add", "--cacheinfo", `160000,${base},nested`);
  git(dir, "commit", "-qm", "fixture gitlink");
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "unsupported-path",
  });
});

it("rejects bad refs, noncanonical roots, invalid UTF-8 and oversized configuration", async (t) => {
  const dir = repo(t);
  writeNpm(dir);
  commit(dir);
  const base = git(dir, "rev-parse", "HEAD");
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "absent-ref", ""), {
    status: "unverified",
    reason: "unresolved-ref",
  });
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", "../elsewhere"), {
    status: "unverified",
    reason: "invalid-lock-root",
  });
  writeFileSync(join(dir, ".npmrc"), Buffer.from([0xc3, 0x28]));
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "invalid-utf8",
  });
  write(dir, ".npmrc", "x".repeat(64 * 1024 + 1));
  commit(dir);
  assert.deepEqual(await readLockfileDriftSnapshots(dir, base, "HEAD", ""), {
    status: "unverified",
    reason: "input-limit",
  });
});
