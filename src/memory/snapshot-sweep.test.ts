import assert from "node:assert/strict";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { SNAPSHOT_PREFIX, sweepStaleSnapshots } from "./snapshot-sweep.js";

const HOUR = 60 * 60 * 1000;
const NOW = Date.UTC(2026, 11, 14, 12, 0, 0);
const DEAD = 999_001;
const LIVE = 999_002;

let root: string;
beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "kit-sweep-"));
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

function snapshot(name: string, ageMs: number, pid?: number | string): string {
  const dir = join(root, SNAPSHOT_PREFIX + name);
  mkdirSync(dir);
  writeFileSync(join(dir, "memory.db"), "x");
  if (pid !== undefined) writeFileSync(join(dir, "owner.pid"), String(pid));
  const t = new Date(NOW - ageMs);
  utimesSync(dir, t, t);
  return dir;
}

const sweep = () =>
  sweepStaleSnapshots({
    root,
    now: () => NOW,
    alive: (pid) => pid === LIVE,
    uid: undefined,
    selfPid: 4242,
  });

describe("sweepStaleSnapshots: owner and age", () => {
  it("removes a directory whose owner process is gone", () => {
    const dir = snapshot("dead", 60_000, DEAD);
    assert.deepEqual(sweep(), [dir]);
    assert.equal(existsSync(dir), false);
  });

  it("keeps a directory whose owner is alive, or is this process", () => {
    const live = snapshot("live", HOUR, LIVE);
    const self = snapshot("self", HOUR, 4242);
    assert.deepEqual(sweep(), []);
    assert.ok(existsSync(live) && existsSync(self));
  });

  it("removes an owned directory older than a day even if the pid is reused", () => {
    const dir = snapshot("reused", 25 * HOUR, LIVE);
    assert.deepEqual(sweep(), [dir]);
  });

  it("uses age for directories without an owner file", () => {
    const fresh = snapshot("fresh", 60_000);
    const old = snapshot("old", 7 * HOUR);
    const junk = snapshot("junk", 60_000, "not-a-pid");
    assert.deepEqual(sweep(), [old]);
    assert.ok(existsSync(fresh) && existsSync(junk));
  });
});

describe("sweepStaleSnapshots: what it never touches", () => {
  it("leaves unrelated entries and symlinks alone", { skip: process.platform === "win32" }, () => {
    const other = join(root, "kit-bak-xyz");
    mkdirSync(other);
    const target = mkdtempSync(join(tmpdir(), "kit-sweep-target-"));
    try {
      symlinkSync(target, join(root, SNAPSHOT_PREFIX + "link"));
      assert.deepEqual(sweep(), []);
      assert.ok(existsSync(other) && existsSync(target));
    } finally {
      rmSync(target, { recursive: true, force: true });
    }
  });

  it("skips directories owned by another user", () => {
    snapshot("foreign", 60_000, DEAD);
    const removed = sweepStaleSnapshots({
      root,
      now: () => NOW,
      alive: () => false,
      uid: -1,
      selfPid: 4242,
    });
    assert.deepEqual(removed, []);
  });

  it("returns an empty list when the temp root is missing", () => {
    assert.deepEqual(sweepStaleSnapshots({ root: join(root, "missing") }), []);
  });
});
