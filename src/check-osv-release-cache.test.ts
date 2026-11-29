import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  chmodSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import {
  osvReleaseCacheKey,
  readOsvReleaseCache,
  writeOsvReleaseCache,
} from "./check-osv-release-cache.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const POSIX = { skip: process.getuid === undefined && "private cache requires POSIX ownership" };
const NOW = Date.UTC(2026, 10, 29);
const DAY = 24 * 60 * 60 * 1000;
const SHA = "3".repeat(64);
const KEY = osvReleaseCacheKey("Go", "example.com/kit/tool", "1.2.3", SHA);
const IDS = ["GO-2026-1234", "GHSA-abcd-efgh-ijkl"];

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "kit-osv-release-cache-")));
  t.after(() => rmTemp(root));
  const home = join(root, ".kit");
  const cacheDirectory = join(home, "osv-release-cache-v1");
  const path = join(cacheDirectory, bucket(KEY) + ".json");
  const options = { home, now: NOW, wallNow: () => NOW + DAY };
  return { root, path, cacheDirectory, options };
}

function bucket(key: string): string {
  return createHash("sha256").update(key).digest("hex").slice(0, 2);
}

function recordFiles(directory: string): string[] {
  return readdirSync(directory).filter((name) => /^[a-f0-9]{2}\.json$/u.test(name));
}

function assertGap(
  answer: ReturnType<typeof readOsvReleaseCache>,
  status: "missing" | "stale" | "malformed" | "partial" | "unavailable",
): void {
  assert.ok("gap" in answer && answer.gap, JSON.stringify(answer));
  assert.equal(answer.gap.status, status);
}

it("records private complete answers including an empty answer", POSIX, async (t) => {
  const { path, cacheDirectory, options } = fixture(t);
  assertGap(readOsvReleaseCache(KEY, options), "missing");
  await writeOsvReleaseCache(KEY, IDS, options);
  assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
  assert.equal(lstatSync(cacheDirectory).mode & 0o777, 0o700);
  assert.equal(lstatSync(path).mode & 0o777, 0o600);
  assert.equal(lstatSync(join(cacheDirectory, ".writer.sqlite")).mode & 0o777, 0o600);
  await writeOsvReleaseCache(KEY, [], options);
  assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: [] });
  assert.deepEqual(recordFiles(cacheDirectory), [bucket(KEY) + ".json"]);
});

it(
  "replaces a complete-empty result with confirmed partial advisory evidence",
  POSIX,
  async (t) => {
    const { options } = fixture(t);
    assert.equal(await writeOsvReleaseCache(KEY, [], options), true);
    const newer = { ...options, now: NOW + 1 };
    assert.equal(await writeOsvReleaseCache(KEY, IDS, { ...newer, partial: true }), true);
    const partial = readOsvReleaseCache(KEY, newer);
    assertGap(partial, "partial");
    assert.deepEqual("ids" in partial && partial.ids, IDS);
    assert.equal(await writeOsvReleaseCache(KEY, [], { ...newer, partial: true }), false);
    assert.deepEqual(readOsvReleaseCache(KEY, newer), partial);
    assert.equal(await writeOsvReleaseCache(KEY, [], { ...newer, now: NOW + 2 }), true);
    assert.deepEqual(readOsvReleaseCache(KEY, { ...newer, now: NOW + 2 }), { ids: [] });
  },
);

it(
  "keeps earlier positive IDs only for the remainder of their original freshness",
  POSIX,
  async (t) => {
    const { options } = fixture(t);
    await writeOsvReleaseCache(KEY, [IDS[0]], options);
    const newer = { ...options, now: NOW + DAY / 2 };
    await writeOsvReleaseCache(KEY, [IDS[1]], { ...newer, partial: true });
    const both = readOsvReleaseCache(KEY, newer);
    assertGap(both, "partial");
    assert.deepEqual("ids" in both && both.ids, IDS);
    const recent = readOsvReleaseCache(KEY, { ...options, now: NOW + DAY });
    assertGap(recent, "partial");
    assert.deepEqual("ids" in recent && recent.ids, [IDS[1]]);
    assertGap(readOsvReleaseCache(KEY, { ...newer, now: newer.now + DAY }), "stale");
  },
);

it(
  "serializes partial writers and protects a newer positive from older complete results",
  POSIX,
  async (t) => {
    const { options } = fixture(t);
    const newest = { ...options, now: NOW + 2 };
    await writeOsvReleaseCache(KEY, [], options);
    assert.deepEqual(
      await Promise.all([
        writeOsvReleaseCache(KEY, [IDS[1]], { ...newest, partial: true }),
        writeOsvReleaseCache(KEY, [IDS[0]], { ...options, now: NOW + 1, partial: true }),
      ]),
      [true, true],
    );
    assert.equal(await writeOsvReleaseCache(KEY, [], options), false);
    assert.equal(await writeOsvReleaseCache(KEY, [], newest), false);
    const partial = readOsvReleaseCache(KEY, newest);
    assertGap(partial, "partial");
    assert.deepEqual("ids" in partial && [...partial.ids].sort(), [...IDS].sort());
  },
);

it("scopes each answer to the exact release tuple and artifact digest", POSIX, async (t) => {
  const { options } = fixture(t);
  await writeOsvReleaseCache(KEY, IDS, options);
  for (const other of [
    osvReleaseCacheKey("npm", "example.com/kit/tool", "1.2.3", SHA),
    osvReleaseCacheKey("Go", "example.com/kit/peer", "1.2.3", SHA),
    osvReleaseCacheKey("Go", "example.com/kit/tool", "1.2.4", SHA),
    osvReleaseCacheKey("Go", "example.com/kit/tool", "1.2.3", "4".repeat(64)),
  ]) {
    assertGap(readOsvReleaseCache(other, options), "missing");
  }
});

it("treats a bucket collision as a miss without mixing evidence", POSIX, async (t) => {
  const { options, cacheDirectory } = fixture(t);
  const seen = new Map<string, string>([[bucket(KEY), KEY]]);
  for (let index = 0; index < 256; index++) {
    const entry = osvReleaseCacheKey("Go", "example.com/tool", "1.2." + index, SHA);
    const slot = bucket(entry);
    const previous = seen.get(slot);
    if (!previous) {
      seen.set(slot, entry);
      continue;
    }
    await writeOsvReleaseCache(previous, IDS, options);
    assertGap(readOsvReleaseCache(entry, options), "missing");
    await writeOsvReleaseCache(entry, [], options);
    assertGap(readOsvReleaseCache(previous, options), "missing");
    assert.deepEqual(readOsvReleaseCache(entry, options), { ids: [] });
    assert.deepEqual(recordFiles(cacheDirectory), [slot + ".json"]);
    return;
  }
  assert.fail("expected a collision in 256 buckets");
});

it("enforces historical timestamps and bounds configurable freshness", POSIX, async (t) => {
  const { options } = fixture(t);
  await writeOsvReleaseCache(KEY, [], options);
  assert.deepEqual(readOsvReleaseCache(KEY, { ...options, now: NOW + DAY - 1 }), { ids: [] });
  assertGap(readOsvReleaseCache(KEY, { ...options, now: NOW + DAY }), "stale");
  assertGap(readOsvReleaseCache(KEY, { ...options, now: NOW + 42, ttlMs: 42 }), "stale");
  assertGap(readOsvReleaseCache(KEY, { ...options, now: NOW - 1 }), "malformed");
  for (const ttlMs of [-1, 0, Infinity, 7 * DAY + 1]) {
    assertGap(readOsvReleaseCache(KEY, { ...options, ttlMs }), "unavailable");
  }
});

it("replaces a future-dated record with a valid current observation", POSIX, async (t) => {
  const { path, options } = fixture(t);
  assert.equal(await writeOsvReleaseCache(KEY, [], options), true);
  writeFileSync(path, JSON.stringify({ v: 1, key: KEY, fetchedAtMs: NOW + DAY + 1, ids: [] }));
  const current = { ...options, now: options.wallNow() };
  assertGap(readOsvReleaseCache(KEY, current), "malformed");
  assert.equal(await writeOsvReleaseCache(KEY, IDS, current), true);
  assert.deepEqual(readOsvReleaseCache(KEY, current), { ids: IDS });
  assert.equal(await writeOsvReleaseCache(KEY, [], { ...current, now: current.now + 1 }), false);
  assert.deepEqual(readOsvReleaseCache(KEY, current), { ids: IDS });
});

it("replaces an oversized private cache record without reading its contents", POSIX, async (t) => {
  const { path, options } = fixture(t);
  assert.equal(await writeOsvReleaseCache(KEY, [], options), true);
  writeFileSync(path, Buffer.alloc(128 * 1024));
  assertGap(readOsvReleaseCache(KEY, options), "unavailable");
  assert.equal(await writeOsvReleaseCache(KEY, IDS, options), true);
  assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
});

it(
  "reclaims an interrupted private stage without following a substituted link",
  POSIX,
  async (t) => {
    const { root, cacheDirectory, options } = fixture(t);
    assert.equal(await writeOsvReleaseCache(KEY, [], options), true);
    const stage = join(cacheDirectory, ".staged-osv-release");
    const external = join(root, "outside-stage");
    writeFileSync(external, "untouched", { mode: 0o600 });
    symlinkSync(external, stage);
    assert.equal(await writeOsvReleaseCache(KEY, IDS, options), false);
    assert.equal(readFileSync(external, "utf8"), "untouched");
    assert.equal(lstatSync(stage).isSymbolicLink(), true);
    unlinkSync(stage);
    writeFileSync(stage, "interrupted output", { mode: 0o600 });
    assert.equal(await writeOsvReleaseCache(KEY, IDS, options), true);
    assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
    assert.deepEqual(readdirSync(cacheDirectory).sort(), [".writer.sqlite", bucket(KEY) + ".json"]);
  },
);

it(
  "refuses unsafe records, IDs and invalid scopes without passing or overwriting",
  POSIX,
  async (t) => {
    const { path, options } = fixture(t);
    await writeOsvReleaseCache(KEY, IDS, options);
    for (const invalid of [[...IDS, IDS[0]], ["advisory\nforgery"], Array(1001).fill("GO-1")]) {
      await writeOsvReleaseCache(KEY, invalid, options);
      assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
    }
    const invalidScope = osvReleaseCacheKey("Go", "example.com/tool", "1.2.3", "not-a-hash");
    await writeOsvReleaseCache(invalidScope, [], options);
    assertGap(readOsvReleaseCache(invalidScope, options), "unavailable");
    const valid = { v: 1, key: KEY, fetchedAtMs: NOW, ids: IDS };
    for (const record of [
      { ...valid, v: 2 },
      { ...valid, fetchedAtMs: NOW + 1 },
      { ...valid, ids: ["bad id"] },
      { ...valid, ids: null },
      { ...valid, partial: true },
    ]) {
      writeFileSync(path, JSON.stringify(record));
      assertGap(readOsvReleaseCache(KEY, options), "malformed");
    }
    writeFileSync(path, Buffer.from([0xff]));
    assertGap(readOsvReleaseCache(KEY, options), "malformed");
    writeFileSync(path, Buffer.alloc(128 * 1024));
    assertGap(readOsvReleaseCache(KEY, options), "unavailable");
  },
);

it(
  "refuses symlinked, hard-linked and nonprivate entries during reads and writes",
  POSIX,
  async (t) => {
    const { root, path, options } = fixture(t);
    await writeOsvReleaseCache(KEY, IDS, options);
    const external = join(root, "external.json");
    const original = readFileSync(path);
    writeFileSync(external, original, { mode: 0o600 });
    unlinkSync(path);
    for (const makeLink of [symlinkSync, linkSync]) {
      makeLink(external, path);
      assertGap(readOsvReleaseCache(KEY, options), "unavailable");
      await writeOsvReleaseCache(KEY, [], options);
      assert.deepEqual(readFileSync(external), original);
      assert.deepEqual(readFileSync(path), original);
      unlinkSync(path);
    }
    writeFileSync(path, original, { mode: 0o644 });
    chmodSync(path, 0o644);
    assertGap(readOsvReleaseCache(KEY, options), "unavailable");
    await writeOsvReleaseCache(KEY, [], options);
    assert.deepEqual(readFileSync(path), original);
  },
);

it(
  "refuses a nonprivate cache directory, symlinked Kit home and relative Kit home",
  POSIX,
  async (t) => {
    const { root, cacheDirectory, options } = fixture(t);
    await writeOsvReleaseCache(KEY, IDS, options);
    chmodSync(cacheDirectory, 0o755);
    assertGap(readOsvReleaseCache(KEY, options), "unavailable");
    await writeOsvReleaseCache(KEY, [], options);
    chmodSync(cacheDirectory, 0o700);
    assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
    const aliased = join(root, "aliased");
    symlinkSync(options.home, aliased, "dir");
    assertGap(readOsvReleaseCache(KEY, { ...options, home: aliased }), "unavailable");
    assertGap(readOsvReleaseCache(KEY, { ...options, home: "relative" }), "unavailable");
    const otherHome = join(root, "other");
    mkdirSync(otherHome, { mode: 0o700 });
    const otherCache = join(otherHome, "osv-release-cache-v1");
    symlinkSync(cacheDirectory, otherCache, "dir");
    const otherOptions = { ...options, home: otherHome };
    assertGap(readOsvReleaseCache(KEY, otherOptions), "unavailable");
    await writeOsvReleaseCache(KEY, [], otherOptions);
    assert.deepEqual(readOsvReleaseCache(KEY, options), { ids: IDS });
  },
);
