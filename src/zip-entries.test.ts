import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { makeZip } from "./release-fixtures.test-support.js";
import { readZipEntries } from "./zip-entries.js";

const LIMITS = { maxEntries: 3, maxEntryBytes: 64 };

describe("readZipEntries", () => {
  it("reads stored and deflated files, and leaves out folders", () => {
    const zip = makeZip([
      { name: "a.json", data: "{}" },
      { name: "dir/", type: "5" },
      { name: "packed", type: "2", link: "deflated text" },
    ]);
    assert.deepEqual(readZipEntries(zip, LIMITS), [
      { name: "a.json", text: "{}" },
      { name: "packed", text: "deflated text" },
    ]);
  });

  it("throws instead of returning part of a list", () => {
    const four = makeZip(["a", "b", "c", "d"].map((name) => ({ name })));
    assert.throws(() => readZipEntries(four, LIMITS), /more than 3 files/);
    const large = makeZip([{ name: "a", data: "x".repeat(65) }]);
    assert.throws(() => readZipEntries(large, LIMITS), /too large/);
    const packed = makeZip([{ name: "a", type: "2", link: "x".repeat(65) }]);
    assert.throws(() => readZipEntries(packed, LIMITS));
    assert.throws(
      () => readZipEntries(Buffer.from("not a zip at all, only text"), LIMITS),
      /not a/,
    );
    const zip64 = makeZip([{ name: "a" }]);
    zip64.writeUInt16LE(0xffff, zip64.length - 22 + 10);
    assert.throws(() => readZipEntries(zip64, LIMITS), /zip64/);
  });
});
