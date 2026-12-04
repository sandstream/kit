import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  listResults,
  loadFindings,
  otherInputs,
  readResult,
  receiptPayload,
  saveFindings,
  sha256,
  summarise,
  writeResult,
  type RigResult,
} from "./store.js";
import type { ConfigStats } from "./report.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const ID = "e".repeat(64);
const OTHER = "f".repeat(64);

const stats: ConfigStats[] = [
  {
    config: "B",
    tune: {
      runs: 3,
      recall: { mean: 0.123456, min: 0, max: 0.5 },
      falsePositiveRate: null,
      perDefect: {},
    },
    holdout: { runs: 0, recall: null, falsePositiveRate: null, perDefect: {} },
    controls: { runs: 3, falsePositiveRate: { mean: 1 / 3, min: 0, max: 1 } },
  },
  {
    config: "A",
    tune: { runs: 3, recall: { mean: 1, min: 1, max: 1 }, falsePositiveRate: null, perDefect: {} },
    holdout: {
      runs: 3,
      recall: { mean: 0.5, min: 0, max: 1 },
      falsePositiveRate: null,
      perDefect: {},
    },
    controls: { runs: 0, falsePositiveRate: null },
  },
];

describe("saveFindings and loadFindings", () => {
  it("stores each file once under its hash and loads them in hash order", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rig-store-"));
    try {
      const a = await saveFindings(dir, ID, "a\n");
      const again = await saveFindings(dir, ID, "a\n");
      const b = await saveFindings(dir, ID, "b\n");
      assert.deepEqual([a.added, again.added, b.added], [true, false, true]);
      assert.equal(a.sha, sha256("a\n"));
      const loaded = await loadFindings(dir, ID);
      assert.deepEqual(
        loaded.map((f) => f.sha),
        [a.sha, b.sha].sort(),
      );
      assert.deepEqual(await loadFindings(dir, OTHER), []);
    } finally {
      rmTemp(dir);
    }
  });
});

describe("writeResult, readResult and otherInputs", () => {
  it("round-trips a result and lists the other inputs on record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rig-result-"));
    try {
      const result = {
        inputId: ID,
        adjudicatedAt: "2026-10-31T00:00:00.000Z",
        outcomes: [],
        unknownTargets: [],
        stats,
        warnings: [],
        receipt: { inputId: ID, findings: [], summary: {}, signature: null },
      } satisfies RigResult;
      await writeResult(dir, result);
      await saveFindings(dir, OTHER, "x\n");
      assert.deepEqual(await readResult(dir, ID), result);
      assert.equal(await readResult(dir, OTHER), null);
      assert.deepEqual(await otherInputs(dir, ID), [OTHER]);
    } finally {
      rmTemp(dir);
    }
  });
});

function adjudication(at: string, caught: string[], signature: string | null = null): RigResult {
  return {
    inputId: ID,
    adjudicatedAt: at,
    outcomes: [
      {
        config: "A",
        run: "r1",
        target: "t1",
        targetKind: "defect",
        caught,
        missed: caught.length ? [] : ["d1"],
        duplicates: 0,
        falsePositives: 0,
        unmatched: 0,
      },
    ],
    unknownTargets: [],
    stats,
    warnings: [],
    receipt: { inputId: ID, findings: ["a".repeat(64)], summary: summarise(stats), signature },
  };
}

describe("writeResult keeps every adjudication", () => {
  it("leaves two write-once records after two adjudications, and result.json is the latest", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rig-history-"));
    try {
      const first = adjudication("2026-12-01T10:00:00.000Z", ["d1"]);
      const second = adjudication("2026-12-02T10:00:00.000Z", []);
      await writeResult(dir, first);
      await writeResult(dir, second);
      const results = join(dir, ".kit", "rig", ID, "results");
      const names = readdirSync(results).sort();
      assert.equal(names.length, 2);
      assert.ok(
        names.every((n) => !n.includes(":")),
        "names are safe on Windows",
      );
      const kept = names.map((n) => JSON.parse(readFileSync(join(results, n), "utf8")));
      assert.deepEqual(kept, [first, second]);
      assert.deepEqual(await readResult(dir, ID), second);
    } finally {
      rmTemp(dir);
    }
  });

  it("does not overwrite a record with the same time and receipt digest", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rig-history-"));
    try {
      const at = "2026-12-01T10:00:00.000Z";
      const a = await writeResult(dir, adjudication(at, ["d1"]));
      const b = await writeResult(dir, adjudication(at, ["d1"]));
      assert.notEqual(a.record, b.record);
      assert.equal((await listResults(dir, ID)).length, 2);
    } finally {
      rmTemp(dir);
    }
  });

  it("keeps a signed receipt byte-exact, so it still verifies from the kept record", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-rig-history-"));
    try {
      const { publicKey, privateKey } = generateKeyPairSync("ed25519");
      const unsigned = adjudication("2026-12-01T10:00:00.000Z", ["d1"]);
      const { inputId, findings, summary } = unsigned.receipt;
      const payload = Buffer.from(receiptPayload(inputId, findings, summary));
      const signed = adjudication(
        unsigned.adjudicatedAt,
        ["d1"],
        sign(null, payload, privateKey).toString("base64"),
      );
      await writeResult(dir, signed);
      const [record] = await listResults(dir, ID);
      const r = record.result!.receipt;
      const again = Buffer.from(receiptPayload(r.inputId, r.findings, r.summary));
      assert.ok(verify(null, again, publicKey, Buffer.from(r.signature!, "base64")));
    } finally {
      rmTemp(dir);
    }
  });
});

describe("summarise and receiptPayload", () => {
  it("rounds to four places and signs the same bytes whatever the order", () => {
    const summary = summarise(stats);
    assert.deepEqual(summary.B, { tuneRecall: 0.1235, holdoutRecall: null, controlFpRate: 0.3333 });
    const reordered = Object.fromEntries(Object.entries(summary).reverse());
    assert.equal(
      receiptPayload(ID, ["2", "1"], summary),
      receiptPayload(ID, ["1", "2"], reordered),
    );
    assert.match(receiptPayload(ID, [], summary), /"kind":"kit-rig-receipt-v1"/);
  });
});
