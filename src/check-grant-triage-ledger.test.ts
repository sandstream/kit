import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { readGrantTriageLedger } from "./check-grant-triage-ledger.js";
import { rmTemp } from "./temp-cleanup.test-support.js";
import { TRIAGE_LOG_FILE } from "./triage-receipt.js";

const NOW = Date.parse("2026-11-25T00:00:00Z");
const npm = { type: "npm", target: "@example/lib@^1", timestamp: "2026-11-24T12:00:00Z" };
const npmBin = { type: "npm-bin", target: "sample-bin", timestamp: "2026-11-24T12:00:00.002Z" };

function fixture(t: TestContext, ledger?: string | Uint8Array) {
  const root = mkdtempSync(join(tmpdir(), "kit-grant-receipts-"));
  t.after(() => rmTemp(root));
  const file = join(root, TRIAGE_LOG_FILE);
  if (ledger !== undefined) writeFileSync(file, ledger);
  return { root, file };
}

it("distinguishes a missing ledger from a readable empty ledger", (t) => {
  const { root, file } = fixture(t);
  const missing = readGrantTriageLedger(root, NOW);
  assert.equal(missing.gap?.status, "missing");
  assert.deepEqual(missing.rows, []);
  writeFileSync(file, " \t\r\n\n");
  assert.deepEqual(readGrantTriageLedger(root, NOW), { rows: [] });
});

it("validates native npm, npm-bin and other receipt forms without requiring optional metadata", (t) => {
  const release = {
    type: "release",
    target: "https://example.invalid/fixture",
    timestamp: "2026-11-23T00:00:00.1Z",
  };
  const { root } = fixture(
    t,
    [
      { ...npm, sandbox: false, deep: false, granter: "fixture", triagedSpec: npm.target },
      { ...npmBin, bin: npmBin.target, package: "@example/lib", state: "unclaimed" },
      { ...release, contentDigest: "sha256:" + "a".repeat(64) },
    ]
      .map((row) => JSON.stringify(row))
      .join("\r\n"),
  );
  assert.deepEqual(readGrantTriageLedger(root, NOW), { rows: [npm, npmBin, release] });
});

it("retains valid rows around torn JSON, invalid UTF-8 and duplicate decoded keys", (t) => {
  const duplicate =
    '{"type":"npm","target":"first","\\u0074arget":"second","timestamp":"2026-11-24T00:00:00Z"}';
  const badEncoding = Buffer.concat([
    Buffer.from('{"type":"npm","target":"'),
    Buffer.of(0xff),
    Buffer.from('","timestamp":"2026-11-24T00:00:00Z"}\n'),
  ]);
  const { root } = fixture(
    t,
    Buffer.concat([
      Buffer.from(JSON.stringify(npm) + '\n{"untrusted-fixture-text":\n' + duplicate + "\n"),
      badEncoding,
      Buffer.from(JSON.stringify(npmBin)),
    ]),
  );
  const observation = readGrantTriageLedger(root, NOW);
  assert.equal(observation.gap?.status, "partial");
  assert.deepEqual(observation.rows, [npm, npmBin]);
  assert.doesNotMatch(observation.gap.reason, /untrusted-fixture-text|first|second/);
});

it("rejects malformed targets and impossible, ambiguous or future npm timestamps", (t) => {
  const badRows = [
    { ...npm, type: null },
    { ...npm, target: "" },
    { ...npm, target: "not a package name" },
    { ...npm, target: "alpha@" },
    { ...npm, timestamp: "2026-02-30T00:00:00Z" },
    { ...npm, timestamp: "2026-11-24T24:00:00Z" },
    { ...npm, timestamp: "2026-11-24T00:00:00" },
    { ...npm, timestamp: "2026-11-25T00:00:00.001Z" },
    null,
    [],
  ];
  const { root, file } = fixture(t);
  for (const row of badRows) {
    writeFileSync(file, JSON.stringify(row) + "\n");
    const observation = readGrantTriageLedger(root, NOW);
    assert.equal(observation.gap?.status, "malformed", JSON.stringify(row));
    assert.deepEqual(observation.rows, []);
  }
});

it("does not parse an oversized record but retains its valid sibling", (t) => {
  const oversized = { ...npm, extra: "a".repeat(64 * 1024) };
  const { root } = fixture(t, JSON.stringify(oversized) + "\n" + JSON.stringify(npmBin) + "\n");
  const observation = readGrantTriageLedger(root, NOW);
  assert.equal(observation.gap?.status, "partial");
  assert.deepEqual(observation.rows, [npmBin]);
});

it("reports both nonregular and oversized ledger files as unavailable", (t) => {
  const directory = fixture(t);
  mkdirSync(directory.file);
  const oversized = fixture(t, JSON.stringify(npm) + "\n");
  truncateSync(oversized.file, 8 * 1024 * 1024 + 1);
  for (const { root } of [directory, oversized]) {
    const observation = readGrantTriageLedger(root, NOW);
    assert.equal(observation.gap?.status, "unavailable");
    assert.deepEqual(observation.rows, []);
    assert.doesNotMatch(observation.gap.reason, /kit-grant-receipts/);
  }
});
