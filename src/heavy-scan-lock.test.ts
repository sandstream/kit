/** One heavy scan at a time: semgrep-core at 700 % and trufflehog at 275 % from parallel sessions. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { heavyScanLockPath, withHeavyScanLock, type LockDeps } from "./heavy-scan-lock.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function setup(over: Partial<LockDeps> = {}) {
  const dir = mkdtempSync(join(tmpdir(), "kit-heavy-lock-"));
  let clock = 1_000_000;
  const waits: number[] = [];
  const deps: Partial<LockDeps> = {
    path: heavyScanLockPath(dir, { KIT_AUDIT_ANCHOR_DIR: dir }),
    pid: 111,
    now: () => clock,
    sleep: async (ms) => {
      waits.push(ms);
      clock += ms;
    },
    alive: () => true,
    maxWaitMs: 60_000,
    onWait: () => {},
    ...over,
  };
  mkdirSync(dirname(deps.path!), { recursive: true });
  return { dir, deps, waits, path: deps.path! };
}

describe("withHeavyScanLock", () => {
  it("holds the lock while the scan runs and removes it after, also when the scan throws", async () => {
    const { dir, deps, path } = setup();
    try {
      const seen = await withHeavyScanLock(
        "semgrep",
        async () => JSON.parse(readFileSync(path, "utf-8")),
        deps,
      );
      assert.equal(seen.pid, 111);
      assert.equal(seen.label, "semgrep");
      assert.equal(existsSync(path), false);
      await assert.rejects(
        withHeavyScanLock("trivy", async () => Promise.reject(new Error("boom")), deps),
      );
      assert.equal(existsSync(path), false);
    } finally {
      rmTemp(dir);
    }
  });

  it("waits while another live process holds it, and runs when it is released", async () => {
    let released = false;
    const { dir, deps, path, waits } = setup({
      sleep: async () => {
        waits.push(1);
        if (waits.length === 3) {
          writeFileSync(path, ""); // the other process removes its lock...
          released = true;
        }
      },
    });
    try {
      writeFileSync(path, JSON.stringify({ pid: 222, label: "trufflehog", at: 1_000_000 }));
      let told = 0;
      const ran = await withHeavyScanLock("semgrep", async () => "ran", {
        ...deps,
        onWait: () => told++,
      });
      assert.equal(ran, "ran");
      assert.equal(released, true);
      assert.equal(waits.length, 3, "polled until the holder was gone");
      assert.equal(told, 1, "told the person once why it waits");
    } finally {
      rmTemp(dir);
    }
  });
});

describe("withHeavyScanLock and a lock it finds", () => {
  it("takes over a lock whose process is gone, or that is older than 30 minutes", async () => {
    const { dir, deps, path, waits } = setup();
    try {
      writeFileSync(path, JSON.stringify({ pid: 222, label: "old", at: 1_000_000 }));
      await withHeavyScanLock("a", async () => {}, { ...deps, alive: () => false });
      writeFileSync(path, JSON.stringify({ pid: 333, label: "old", at: 1_000_000 - 31 * 60_000 }));
      await withHeavyScanLock("b", async () => {}, deps);
      assert.deepEqual(waits, []);
      assert.equal(existsSync(path), false);
    } finally {
      rmTemp(dir);
    }
  });

  it("runs a nested scan of the same process at once and leaves the outer lock in place", async () => {
    const { dir, deps, path } = setup();
    try {
      await withHeavyScanLock(
        "outer",
        async () => {
          await withHeavyScanLock("inner", async () => {}, deps);
          assert.equal(JSON.parse(readFileSync(path, "utf-8")).label, "outer");
        },
        deps,
      );
      assert.equal(existsSync(path), false);
    } finally {
      rmTemp(dir);
    }
  });

  it("runs anyway after the longest wait, and leaves the other process's lock alone", async () => {
    const { dir, deps, path } = setup({ maxWaitMs: 10_000 });
    try {
      const other = JSON.stringify({ pid: 222, label: "stuck", at: 1_000_000 });
      writeFileSync(path, other);
      assert.equal(await withHeavyScanLock("semgrep", async () => 7, deps), 7);
      assert.equal(readFileSync(path, "utf-8"), other);
    } finally {
      rmTemp(dir);
    }
  });
});
