import assert from "node:assert/strict";
import { mkdirSync, rmSync, symlinkSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { npmLockfileCover } from "./check-pinned-lockfile.js";
import { integrity } from "./incoming-trust/npm-lock.test-support.js";
import { commit, git, repo, write } from "./post-pull-audit.test-support.js";

const PACKAGE = "package.json";
const LOCK = "package-lock.json";
const SHRINKWRAP = "npm-shrinkwrap.json";
const identity = { name: "pins-fixture", version: "1.0.0" };
const declared = { dependencies: { alpha: "^1.2.0" }, devDependencies: { beta: "~2.0.0" } };
const manifest = { ...identity, ...declared };
const manifestText = JSON.stringify(manifest);

function packageSlot(name: string, version: string) {
  const filename = name.split("/").at(-1);
  return {
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${filename}-${version}.tgz`,
    integrity,
  };
}

const slots = {
  "node_modules/alpha": packageSlot("alpha", "1.2.3"),
  "node_modules/beta": packageSlot("beta", "2.0.1"),
};

function lock(
  version = 3,
  records: Record<string, ReturnType<typeof packageSlot> & { name?: string }> = slots,
  declarations = declared,
): string {
  return JSON.stringify({
    ...identity,
    lockfileVersion: version,
    packages: { "": { ...identity, ...declarations }, ...records },
  });
}

function project(t: TestContext, nested = ""): string {
  const dir = join(repo(t), nested);
  write(dir, PACKAGE, manifestText);
  commit(dir);
  return dir;
}

it("covers recorded exact versions in the matching commit from a Git subdirectory", async (t) => {
  const dir = project(t, join("packages", "fixture with spaces"));
  write(dir, LOCK, lock());
  commit(dir);
  assert.deepEqual(
    await npmLockfileCover(dir, manifest, Buffer.from(manifestText), ["alpha", "beta"]),
    {
      covered: LOCK,
    },
  );
});

it("does not count a lockfile that is untracked or staged without a commit", async (t) => {
  const dir = project(t);
  assert.deepEqual(await npmLockfileCover(dir, manifest), {});
  write(dir, LOCK, lock());
  const uncommitted = { reason: "package-lock.json is not committed at HEAD" };
  assert.deepEqual(await npmLockfileCover(dir, manifest), uncommitted);
  git(dir, "add", "--", LOCK);
  assert.deepEqual(await npmLockfileCover(dir, manifest), uncommitted);
});

it("refuses a committed inventory with a required root slot missing", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock(3, {}));
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "package-lock.json does not contain complete recorded npm dependency evidence",
  });
});

it("refuses a structurally present root slot without an exact recorded version", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock(3, { ...slots, "node_modules/alpha": packageSlot("alpha", "^1.2.0") }));
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "package-lock.json lacks an exact recorded artifact matching a dependency range",
  });
});

it("refuses an exact installed version below the declared minimum in the same major", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock(3, { ...slots, "node_modules/alpha": packageSlot("alpha", "1.1.9") }));
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(manifestText), ["alpha"]), {
    reason: "package-lock.json lacks an exact recorded artifact matching a dependency range",
  });
});

it("uses the npm alias installation path and checks the recorded target's name and version", async (t) => {
  const dir = project(t);
  const target = "@fixture/upstream";
  const declarations = { ...declared, dependencies: { alpha: `npm:${target}@1.x` } };
  const aliasedManifest = { ...identity, ...declarations };
  const input = JSON.stringify(aliasedManifest);
  const records = {
    ...slots,
    "node_modules/alpha": { ...packageSlot(target, "1.2.3"), name: target },
  };
  write(dir, PACKAGE, input);
  write(dir, LOCK, lock(3, records, declarations));
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, aliasedManifest, Buffer.from(input), ["alpha"]), {
    covered: LOCK,
  });
});

it("requires the selected artifact to agree with each root declaration of the same name", async (t) => {
  const dir = project(t);
  const declarations = {
    ...declared,
    devDependencies: { ...declared.devDependencies, alpha: "^2.0.0" },
  };
  const conflictingManifest = { ...identity, ...declarations };
  const input = JSON.stringify(conflictingManifest);
  write(dir, PACKAGE, input);
  write(dir, LOCK, lock(3, slots, declarations));
  commit(dir);
  assert.deepEqual(
    await npmLockfileCover(dir, conflictingManifest, Buffer.from(input), ["alpha"]),
    {
      reason: "package-lock.json lacks an exact recorded artifact matching a dependency range",
    },
  );
});

it("refuses a stale commit and a matching lockfile written over it in the checkout", async (t) => {
  const dir = project(t);
  const stale = { ...declared, dependencies: { alpha: "^1.1.0" } };
  write(dir, LOCK, lock(3, slots, stale));
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "package-lock.json is committed but out of sync with package.json",
  });
  write(dir, LOCK, lock());
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "package-lock.json differs from its committed HEAD bytes",
  });
});

it("requires the committed manifest bytes and the caller's exact observed manifest", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock());
  commit(dir);
  const reformatted = JSON.stringify(manifest, null, 2);
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(reformatted), ["alpha"]), {
    reason: "package.json changed after its dependency declarations were read",
  });
  write(dir, PACKAGE, reformatted);
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(reformatted), ["alpha"]), {
    reason: "package.json differs from its committed HEAD bytes",
  });
});

it("accepts only line-ending conversion between HEAD and the checkout", async (t) => {
  const dir = project(t);
  const lfManifest = JSON.stringify(manifest, null, 2) + "\n";
  const lfLock = JSON.stringify(JSON.parse(lock()), null, 2) + "\n";
  write(dir, PACKAGE, lfManifest);
  write(dir, LOCK, lfLock);
  commit(dir);

  const crlfManifest = lfManifest.replaceAll("\n", "\r\n");
  const crlfLock = lfLock.replaceAll("\n", "\r\n");
  write(dir, PACKAGE, crlfManifest);
  write(dir, LOCK, crlfLock);
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(crlfManifest), ["alpha"]), {
    covered: LOCK,
  });
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(lfManifest), ["alpha"]), {
    reason: "package.json changed after its dependency declarations were read",
  });

  write(dir, LOCK, crlfLock.replace('"1.2.3"', '"1.2.4"'));
  assert.deepEqual(await npmLockfileCover(dir, manifest, Buffer.from(crlfManifest), ["alpha"]), {
    reason: "package-lock.json differs from its committed HEAD bytes",
  });
});

it("refuses a malformed or unsupported effective lock with matching Git bytes", async (t) => {
  const dir = project(t);
  for (const body of ["{", lock(1)]) {
    write(dir, LOCK, body);
    commit(dir);
    assert.deepEqual(await npmLockfileCover(dir, manifest), {
      reason: "package-lock.json does not contain complete recorded npm dependency evidence",
    });
  }
});

it("accepts committed v2 shrinkwrap and refuses a local shrinkwrap that shadows a committed lock", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock());
  commit(dir);
  write(dir, SHRINKWRAP, lock(2));
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "npm-shrinkwrap.json is not committed at HEAD",
  });
  commit(dir);
  write(dir, LOCK, "different bytes in the inactive lock");
  assert.deepEqual(await npmLockfileCover(dir, manifest), { covered: SHRINKWRAP });
  rmSync(join(dir, SHRINKWRAP));
  write(dir, LOCK, lock());
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "npm-shrinkwrap.json is not available as a bounded regular checkout file",
  });
});

it("refuses a nonregular effective checkout file", async (t) => {
  const dir = project(t);
  write(dir, LOCK, lock());
  commit(dir);
  rmSync(join(dir, LOCK));
  mkdirSync(join(dir, LOCK));
  assert.deepEqual(await npmLockfileCover(dir, manifest), {
    reason: "package-lock.json is not a regular file in both HEAD and the checkout",
  });
});

it(
  "refuses a symlink to matching lockfile bytes",
  {
    skip:
      process.platform === "win32" ? "Creating a file symlink requires Windows privilege" : false,
  },
  async (t) => {
    const dir = project(t);
    write(dir, LOCK, lock());
    commit(dir);
    rmSync(join(dir, LOCK));
    write(dir, "matching.json", lock());
    symlinkSync("matching.json", join(dir, LOCK));
    assert.deepEqual(await npmLockfileCover(dir, manifest), {
      reason: "package-lock.json is not a regular file in both HEAD and the checkout",
    });
  },
);

it("keeps ranges unpinned under strict_pins despite matching Git inputs", async (t) => {
  const dir = project(t);
  write(dir, ".kit.toml", "[scan]\nstrict_pins = true\n");
  write(dir, LOCK, lock());
  commit(dir);
  assert.deepEqual(await npmLockfileCover(dir, manifest), {});
});
