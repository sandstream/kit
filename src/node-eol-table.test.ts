import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { NODE_EOL, NODE_EOL_SOURCE, pinnedNodeLineEnd } from "./node-eol-table.js";
import type { WatchEntry } from "./upstream-watch.js";

const NOW = Date.parse("2026-12-05T12:00:00Z");

describe("the pinned Node end-of-life table", () => {
  it("lists integer majors with plain dates", () => {
    for (const [major, end] of Object.entries(NODE_EOL)) {
      assert.match(major, /^\d+$/);
      assert.match(end, /^\d{4}-\d{2}-\d{2}$/, major);
      assert.ok(!Number.isNaN(Date.parse(end)), major);
    }
  });

  it("fails a past end date, passes a future one, and claims nothing for an unlisted major", () => {
    assert.deepEqual(pinnedNodeLineEnd("20.19.0", NOW), { ended: true, end: "2026-04-30" });
    assert.deepEqual(pinnedNodeLineEnd("24.13.1", NOW), { ended: false, end: "2028-04-30" });
    assert.equal(pinnedNodeLineEnd("99.0.0", NOW), null);
    assert.equal(pinnedNodeLineEnd("0.12.18", NOW), null);
    assert.equal(pinnedNodeLineEnd("constructor", NOW), null);
  });

  it("is watched: the upstream-watch row pins the blob the table was read from", () => {
    const contract = JSON.parse(
      readFileSync(
        join(import.meta.dirname, "..", "contracts", "upstream-watch-copies.json"),
        "utf8",
      ),
    ) as { entries: WatchEntry[] };
    const row = contract.entries.find((e) => e.id === "runtime/node-release-schedule");
    assert.ok(row, "contracts/upstream-watch-copies.json has no runtime/node-release-schedule row");
    assert.deepEqual(row.source, {
      kind: "github-file",
      repo: NODE_EOL_SOURCE.repo,
      path: NODE_EOL_SOURCE.path,
    });
    assert.equal(row.owner, "src/node-eol-table.ts");
    assert.equal(NODE_EOL_SOURCE.pinned, `blob-${NODE_EOL_SOURCE.blob.slice(0, 12)}`);
    assert.equal(row.pinned, NODE_EOL_SOURCE.pinned);
  });
});
