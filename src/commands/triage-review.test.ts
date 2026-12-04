import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ReviewDeps } from "../triage-review-evidence.js";
import { TRIAGE_LOG_FILE } from "../triage-receipt.js";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { cmdTriageReview } from "./triage-review.js";

const CLI = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

/** OSV answers one MAL- record published after the PASS; the registry answers the version. */
const flagged: ReviewDeps = {
  env: {},
  now: () => 0,
  getJson: async () => null,
  airGap: async () => ({ enabled: false, mirrors: {} }),
  getDoc: async () => ({ status: 200, body: { versions: { "1.0.0": {} }, time: {} } }),
  postJson: async () => ({ vulns: [{ id: "MAL-2026-9", published: "2026-11-20T00:00:00Z" }] }),
};

function ledgerDir(text: string | null): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-triage-review-"));
  if (text !== null) writeFileSync(join(dir, TRIAGE_LOG_FILE), text);
  return dir;
}

const PASS = `${JSON.stringify({ timestamp: "2026-11-01T00:00:00Z", type: "npm", target: "evil@1.0.0" })}\n`;

async function quietly<T>(fn: () => Promise<T>): Promise<T> {
  const [log, err] = [console.log, console.error];
  console.log = () => {};
  console.error = () => {};
  try {
    return await fn();
  } finally {
    [console.log, console.error] = [log, err];
  }
}

describe("kit triage review exit status", () => {
  it("--enforce fails on a false-pass; without it the run passes", async () => {
    const dir = ledgerDir(PASS);
    try {
      assert.equal(await quietly(() => cmdTriageReview([], flagged, dir)), true);
      assert.equal(await quietly(() => cmdTriageReview(["--enforce"], flagged, dir)), false);
    } finally {
      rmTemp(dir);
    }
  });

  it("--enforce fails on a withdrawn-date-unknown row", async () => {
    const yanked: ReviewDeps = {
      ...flagged,
      getDoc: async () => ({
        status: 200,
        body: { versions: { "1.0.0": { deprecated: "gone" } }, time: {} },
      }),
      postJson: async () => ({ vulns: [] }),
    };
    const dir = ledgerDir(PASS);
    try {
      assert.equal(await quietly(() => cmdTriageReview([], yanked, dir)), true);
      assert.equal(await quietly(() => cmdTriageReview(["--enforce"], yanked, dir)), false);
    } finally {
      rmTemp(dir);
    }
  });

  it("no ledger passes; an unreadable ledger and a bad --since fail", async () => {
    const none = ledgerDir(null);
    const unreadable = ledgerDir(null);
    mkdirSync(join(unreadable, TRIAGE_LOG_FILE));
    try {
      assert.equal(await quietly(() => cmdTriageReview(["--enforce"], flagged, none)), true);
      assert.equal(await quietly(() => cmdTriageReview([], flagged, unreadable)), false);
      assert.equal(await quietly(() => cmdTriageReview(["--since", "soon"], flagged, none)), false);
    } finally {
      rmTemp(none);
      rmTemp(unreadable);
    }
  });
});

describe("kit triage review from the CLI", () => {
  it("runs as a triage subcommand and, air-gapped, reports a row unverifiable without a fetch", () => {
    const dir = ledgerDir(PASS);
    try {
      const run = spawnSync(process.execPath, [CLI, "triage", "review", "--json", "--enforce"], {
        cwd: dir,
        encoding: "utf8",
        env: { ...process.env, KIT_AIRGAP: "1", NODE_NO_WARNINGS: "1", KIT_OSV_API: "" },
      });
      assert.equal(run.status, 0, run.stderr);
      const out = JSON.parse(run.stdout) as { counts: Record<string, number>; rate: null };
      assert.equal(out.counts.unverifiable, 1);
      assert.equal(out.rate, null);
    } finally {
      rmTemp(dir);
    }
  });
});
