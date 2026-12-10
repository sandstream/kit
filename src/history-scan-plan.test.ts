/**
 * trufflehog read the whole Git history on every `kit check`, in every session, for minutes at
 * 275 % CPU. Now a full scan is stored and the next check reads only the new commits.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  FULL_SCAN_EVERY_MS,
  historyStatePath,
  ignoreFileHash,
  readHistoryState,
  scanHistoryReusing,
  writeHistoryState,
  type HistoryScanDeps,
  type HistoryScanState,
} from "./history-scan-plan.js";
import type { SecurityCheckResult } from "./security-types.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const A = "a".repeat(40);
const B = "b".repeat(40);
const NOW = Date.UTC(2026, 11, 10);
const FULL_ROW: SecurityCheckResult = {
  category: "secrets",
  name: "secrets scan",
  status: "warn",
  detail: "374 unverified secret-shaped string(s) in history",
};

function harness(state: HistoryScanState | null, over: Partial<HistoryScanDeps> = {}) {
  const scans: string[][] = [];
  const writes: HistoryScanState[] = [];
  let clean = true;
  const deps: HistoryScanDeps = {
    now: () => NOW,
    head: async () => B,
    isAncestor: async () => true,
    read: () => state,
    write: (s) => writes.push(s),
    forceFull: false,
    ...over,
  };
  const scan = async (extra: string[]) => {
    scans.push(extra);
    return extra.length
      ? { row: { ...FULL_ROW, detail: "short" }, clean }
      : { row: FULL_ROW, clean: false };
  };
  return { deps, scans, writes, scan, setClean: (v: boolean) => (clean = v) };
}

const stored = (over: Partial<HistoryScanState> = {}): HistoryScanState => ({
  head: A,
  fullAt: NOW - 86_400_000,
  ignoreHash: ignoreFileHash(null),
  row: FULL_ROW,
  ...over,
});

describe("scanHistoryReusing", () => {
  it("reads only the new commits and keeps the stored full scan's row when nothing new is found", async () => {
    const h = harness(stored());
    const row = await scanHistoryReusing("/repo", null, h.scan, h.deps);
    assert.deepEqual(h.scans, [["--since-commit", A, "--branch", B]]);
    assert.equal(row.status, "warn");
    assert.match(
      row.detail,
      /^374 unverified .* \(commits aaaaaaaaaaaa\.\.bbbbbbbbbbbb scanned now/,
    );
    assert.match(row.detail, /full scan of 2026-12-09; KIT_HISTORY_SCAN=full scans all\)$/);
    assert.equal(h.writes[0].head, B, "the next check starts after this commit");
    assert.equal(
      h.writes[0].fullAt,
      NOW - 86_400_000,
      "a short scan does not move the full-scan date",
    );
  });

  it("runs a full scan at once when the new commits hold a finding", async () => {
    const h = harness(stored());
    h.setClean(false);
    const row = await scanHistoryReusing("/repo", null, h.scan, h.deps);
    assert.deepEqual(h.scans, [["--since-commit", A, "--branch", B], []]);
    assert.equal(row, FULL_ROW);
    assert.equal(h.writes.at(-1)?.fullAt, NOW);
  });

  it("scans nothing when HEAD has not moved", async () => {
    const h = harness(stored({ head: B }));
    const row = await scanHistoryReusing("/repo", null, h.scan, h.deps);
    assert.deepEqual(h.scans, []);
    assert.match(row.detail, /no new commits since the full scan of 2026-12-09/);
  });

  for (const [why, state, over, ignore] of [
    ["no stored scan", null, {}, null],
    ["a full scan older than 7 days", stored({ fullAt: NOW - FULL_SCAN_EVERY_MS - 1 }), {}, null],
    [".kit-secretsignore changed", stored(), {}, "new entry\n"],
    ["rewritten history", stored(), { isAncestor: async () => false }, null],
    ["KIT_HISTORY_SCAN=full", stored(), { forceFull: true }, null],
  ] as const) {
    it(`scans the whole history after ${why}, and stores it`, async () => {
      const h = harness(state, over);
      const row = await scanHistoryReusing("/repo", ignore, h.scan, h.deps);
      assert.deepEqual(h.scans, [[]]);
      assert.equal(row, FULL_ROW);
      assert.deepEqual(h.writes, [
        { head: B, fullAt: NOW, ignoreHash: ignoreFileHash(ignore), row: FULL_ROW },
      ]);
    });
  }
});

describe("the stored history scan", () => {
  it("round-trips per repository, and reads a damaged or foreign file as missing", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-history-scan-"));
    try {
      const env = { KIT_AUDIT_ANCHOR_DIR: dir };
      const path = historyStatePath(dir, dir, env);
      assert.notEqual(path, historyStatePath(join(dir, "other"), dir, env));
      writeHistoryState(path, stored());
      assert.deepEqual(readHistoryState(path), stored());
      writeFileSync(path, JSON.stringify({ ...stored(), head: "not-a-sha" }));
      assert.equal(readHistoryState(path), null);
      writeFileSync(path, "{");
      assert.equal(readHistoryState(path), null);
    } finally {
      rmTemp(dir);
    }
  });
});
