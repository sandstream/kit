import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  chmodSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  renameSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { it, type TestContext } from "node:test";

import { observeMiseAquaInstallation } from "./check-mise-aqua-inventory.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const bytes = Buffer.from("synthetic Trivy fixture\n");
const pin = {
  version: "1.2.3",
  sha256: createHash("sha256").update(bytes).digest("hex"),
  size: bytes.length,
};
const trivy = { directory: "aqua-aquasecurity-trivy", executable: "trivy" };
const trufflehog = { directory: "aqua-trufflesecurity-trufflehog", executable: "trufflehog" };
const posix = {
  skip: process.platform === "win32" && "Aqua observation requires POSIX permissions",
};

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-mise-aqua-inventory-")));
  t.after(() => rmTemp(root));
  const home = join(root, "home");
  const installs = join(home, "installs");
  const roots = { home, env: { MISE_INSTALLS_DIR: installs } };
  mkdirSync(home);
  return { root, home, installs, roots };
}

function writeBinary(installs: string, version = pin.version, content = bytes, layout = trivy) {
  const path = join(installs, layout.directory, version, layout.executable);
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content, { mode: 0o700 });
  return path;
}

function observeTrivy(
  releasePin: typeof pin,
  roots: Parameters<typeof observeMiseAquaInstallation>[1],
) {
  return observeMiseAquaInstallation(releasePin, roots, trivy);
}

function assertGap(
  observed: ReturnType<typeof observeMiseAquaInstallation>,
  status: "missing" | "partial" | "unsupported",
  reason: RegExp,
): void {
  assert.ok(observed.kind === "gap");
  assert.equal(observed.gap.status, status);
  assert.match(observed.gap.reason, reason);
}

it(
  "observes only the configured physical Aqua version in the explicit installs directory",
  posix,
  (t) => {
    const { root, home, installs } = fixture(t);
    const path = writeBinary(installs);
    const data = join(root, "data");
    writeBinary(join(data, "installs"), pin.version, Buffer.from("wrong"));
    writeBinary(installs, "1.2.4");
    const observed = observeTrivy(pin, {
      home,
      env: { MISE_INSTALLS_DIR: installs, MISE_DATA_DIR: data },
    });
    assert.ok(observed.kind === "match");
    assert.equal(observed.path, path);
    assert.equal(observed.unchanged(), true);
  },
);

it("uses the mise data directory before XDG and home defaults", posix, (t) => {
  const { root, home } = fixture(t);
  const data = join(root, "data");
  const xdg = join(root, "xdg");
  const dataPath = writeBinary(join(data, "installs"));
  const xdgPath = writeBinary(join(xdg, "mise", "installs"));
  const homePath = writeBinary(join(home, ".local", "share", "mise", "installs"));
  for (const [env, path] of [
    [{ MISE_DATA_DIR: data, XDG_DATA_HOME: xdg }, dataPath],
    [{ XDG_DATA_HOME: xdg }, xdgPath],
    [{}, homePath],
  ] as const) {
    const observed = observeTrivy(pin, { home, env });
    assert.ok(observed.kind === "match");
    assert.equal(observed.path, path);
  }
});

it("canonicalizes an ancestor alias and invalidates the observation when it moves", posix, (t) => {
  const { root, home } = fixture(t);
  const first = join(root, "first");
  const second = join(root, "second");
  const alias = join(root, "active");
  const path = writeBinary(join(first, "installs"));
  writeBinary(join(second, "installs"));
  symlinkSync(first, alias, "dir");
  const observed = observeTrivy(pin, {
    home,
    env: { MISE_INSTALLS_DIR: join(alias, "installs") },
  });
  assert.ok(observed.kind === "match");
  assert.equal(observed.path, path);
  assert.equal(observed.unchanged(), true);
  unlinkSync(alias);
  symlinkSync(second, alias, "dir");
  assert.equal(observed.unchanged(), false);
});

it("does not follow a link at the installs root, concrete version or binary", posix, (t) => {
  const { root, home, installs, roots } = fixture(t);
  const path = writeBinary(installs);
  const linkedRoot = join(root, "linked-installs");
  symlinkSync(installs, linkedRoot, "dir");
  assertGap(
    observeTrivy(pin, { home, env: { MISE_INSTALLS_DIR: linkedRoot + "/" } }),
    "unsupported",
    /nonphysical directory/,
  );

  const slot = dirname(path);
  const externalSlot = join(root, "external-version");
  renameSync(slot, externalSlot);
  symlinkSync(externalSlot, slot, "dir");
  assertGap(observeTrivy(pin, roots), "unsupported", /nonphysical directory/);

  unlinkSync(slot);
  mkdirSync(slot);
  symlinkSync(join(externalSlot, "trivy"), path, "file");
  assertGap(observeTrivy(pin, roots), "unsupported", /regular file/);

  unlinkSync(path);
  linkSync(join(externalSlot, "trivy"), path);
  assertGap(observeTrivy(pin, roots), "unsupported", /singly linked/);
});

it("reports incomplete and alternate installed layouts as coverage gaps", posix, (t) => {
  const { installs, roots } = fixture(t);
  const path = writeBinary(installs);
  const incomplete = join(dirname(path), "incomplete");
  symlinkSync(join(dirname(path), "missing"), incomplete, "file");
  assertGap(observeTrivy(pin, roots), "partial", /marked incomplete/);
  unlinkSync(incomplete);
  mkdirSync(join(dirname(path), ".mise-bins"));
  assertGap(observeTrivy(pin, roots), "unsupported", /alternate bin layout/);
});

it(
  "distinguishes stable size, digest and permissions mismatches from a missing binary",
  posix,
  (t) => {
    const { installs, roots } = fixture(t);
    const different = Buffer.from(bytes);
    different[0] ^= 1;
    const path = writeBinary(installs, pin.version, different);
    assert.deepEqual(observeTrivy(pin, roots), { kind: "mismatch" });
    writeFileSync(path, bytes.subarray(1));
    assert.deepEqual(observeTrivy(pin, roots), { kind: "mismatch" });
    writeFileSync(path, bytes);
    chmodSync(path, 0o600);
    assert.deepEqual(observeTrivy(pin, roots), { kind: "mismatch" });
    chmodSync(path, 0o722);
    assert.deepEqual(observeTrivy(pin, roots), { kind: "mismatch" });
    unlinkSync(path);
    assertGap(observeTrivy(pin, roots), "missing", /binary was not found/);
  },
);

it(
  "invalidates the observation when another binary with the same bytes replaces the path",
  posix,
  (t) => {
    const { installs, roots } = fixture(t);
    const path = writeBinary(installs);
    const observed = observeTrivy(pin, roots);
    assert.ok(observed.kind === "match");
    renameSync(path, path + ".old");
    writeBinary(installs);
    assert.equal(observed.unchanged(), false);
  },
);

it(
  "refuses mutable, traversing or oversized pins before inspecting an installation",
  posix,
  (t) => {
    const { roots } = fixture(t);
    for (const candidate of [
      { ...pin, version: "latest" },
      { ...pin, version: "../1.2.3" },
      { ...pin, size: 257 * 1024 * 1024 },
      { ...pin, sha256: "bad" },
    ]) {
      assertGap(observeTrivy(candidate, roots), "unsupported", /release pin/);
    }
  },
);

it("binds TruffleHog to its own pinned slot and rechecks that exact binary", posix, (t) => {
  const { installs, roots } = fixture(t);
  writeBinary(installs);
  writeBinary(installs, "1.2.4", bytes, trufflehog);
  assertGap(observeMiseAquaInstallation(pin, roots, trufflehog), "missing", /installation/);

  const path = writeBinary(installs, pin.version, bytes, trufflehog);
  const observed = observeMiseAquaInstallation(pin, roots, trufflehog);
  assert.ok(observed.kind === "match");
  assert.equal(observed.path, path);
  assert.equal(observed.unchanged(), true);
  renameSync(path, path + ".old");
  writeBinary(installs, pin.version, bytes, trufflehog);
  assert.equal(observed.unchanged(), false);
});

it("rejects a layout that traverses to an otherwise matching Aqua file", posix, (t) => {
  const { installs, roots } = fixture(t);
  writeBinary(installs);
  for (const layout of [
    { ...trivy, directory: `${trufflehog.directory}/../${trivy.directory}` },
    { ...trivy, executable: `../${pin.version}/${trivy.executable}` },
    { ...trivy, executable: `..\\${pin.version}\\${trivy.executable}` },
  ]) {
    assertGap(observeMiseAquaInstallation(pin, roots, layout), "unsupported", /path components/);
  }
});
