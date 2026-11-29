import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { readMcpPin, saveMcpPin, type McpPin } from "./mcp-pins.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const PIN = ".kit-mcp-pins.json";
const pin = (letter: string): McpPin => ({
  hash: letter.repeat(64),
  toolCount: 1,
  pinnedAt: "2026-01-01T00:00:00.000Z",
});

it("retains unrelated entries and refuses a stale same-server update", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-mcp-pins-"));
  t.after(() => rmTemp(root));
  await saveMcpPin(root, "first", undefined, pin("a"));
  await saveMcpPin(root, "__proto__", undefined, pin("b"));
  await assert.rejects(saveMcpPin(root, "first", undefined, pin("c")), /pin changed/);
  assert.deepEqual(readMcpPin(root, "first"), pin("a"));
  assert.deepEqual(readMcpPin(root, "__proto__"), pin("b"));
  assert.equal(readMcpPin(root, "constructor"), undefined);
  assert.equal(existsSync(join(root, PIN + ".pending")), false);
});

it("preserves an ambiguous pin file byte for byte", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-mcp-pins-corrupt-"));
  t.after(() => rmTemp(root));
  const data = '{"server":{},"server":{}}\n';
  const path = join(root, PIN);
  writeFileSync(path, data);
  assert.throws(() => readMcpPin(root, "server"), /malformed/);
  await assert.rejects(saveMcpPin(root, "new", undefined, pin("c")), /malformed/);
  assert.equal(readFileSync(path, "utf8"), data);
  assert.equal(existsSync(join(root, PIN + ".pending")), false);
});

it("rejects a stale update after only the instruction hash changed", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-mcp-pins-stale-instructions-"));
  t.after(() => rmTemp(root));
  const first = { ...pin("a"), instructionsHash: "b".repeat(64) };
  const newer = { ...first, instructionsHash: "c".repeat(64) };
  const stale = { ...first, instructionsHash: "d".repeat(64) };
  await saveMcpPin(root, "fixture", undefined, first);
  const snapshot = readMcpPin(root, "fixture");
  assert.deepEqual(snapshot, first);
  await saveMcpPin(root, "fixture", snapshot, newer);
  const saved = readFileSync(join(root, PIN));
  await assert.rejects(saveMcpPin(root, "fixture", snapshot, stale), /pin changed/);
  assert.deepEqual(readMcpPin(root, "fixture"), newer);
  assert.deepEqual(readFileSync(join(root, PIN)), saved);
  assert.equal(existsSync(join(root, PIN + ".pending")), false);
});

it("refuses an invalid instruction hash without changing or staging a pin", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-mcp-pins-invalid-instructions-"));
  t.after(() => rmTemp(root));
  const valid = pin("a");
  await saveMcpPin(root, "fixture", undefined, valid);
  const path = join(root, PIN);
  const invalid = { ...valid, instructionsHash: "not-a-hash" };
  const original = readFileSync(path);
  await assert.rejects(saveMcpPin(root, "fixture", valid, invalid), /malformed/);
  assert.deepEqual(readFileSync(path), original);
  writeFileSync(path, JSON.stringify({ fixture: invalid }));
  assert.throws(() => readMcpPin(root, "fixture"), /malformed/);
  assert.equal(existsSync(path + ".pending"), false);
});

it("preserves the existing pin and a pending file it did not create", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-mcp-pins-pending-"));
  t.after(() => rmTemp(root));
  await saveMcpPin(root, "first", undefined, pin("a"));
  const path = join(root, PIN);
  const previous = readFileSync(path);
  writeFileSync(path + ".pending", "interrupted update");
  await assert.rejects(saveMcpPin(root, "new", undefined, pin("b")), { code: "EEXIST" });
  assert.deepEqual(readFileSync(path), previous);
  assert.equal(readFileSync(path + ".pending", "utf8"), "interrupted update");
});
