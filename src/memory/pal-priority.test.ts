import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { palByPriority, palRank } from "./pal-priority.js";
import type { PendingAction } from "./pal.js";

const item = (over: Partial<PendingAction>): PendingAction => ({
  id: "x",
  status: "open",
  title: "t",
  detail: null,
  scope: null,
  kind: "finding",
  verify_cmd: null,
  verify_check: null,
  created_at: "2026-01-01 00:00:00",
  next_check: null,
  snooze_until: null,
  closed_at: null,
  verify_passes: 0,
  origin_device: null,
  origin_root: null,
  claimed_by: null,
  claimed_at: null,
  ...over,
});

describe("PAL priority", () => {
  it("ranks a conflict, then a failure, then a manual item, then a warning, then the rest", () => {
    assert.equal(palRank(item({ state_conflict: 1, title: "x: warn" })), 0);
    assert.equal(palRank(item({ title: "npm audit: fail" })), 1);
    assert.equal(palRank(item({ kind: "manual", title: "Plan: release" })), 2);
    assert.equal(palRank(item({ title: "secrets scan: warn" })), 3);
    assert.equal(palRank(item({ title: "something else" })), 4);
  });

  it("puts this folder's items first, then the group, then the oldest, then the id", () => {
    const root = "/p";
    const items = [
      item({ id: "w-other", title: "a: warn", origin_root: "/elsewhere" }),
      item({ id: "w-new", title: "a: warn", origin_root: root, created_at: "2026-02-01 00:00:00" }),
      item({ id: "w-old", title: "a: warn", origin_root: root }),
      item({ id: "f", title: "b: fail", origin_root: "/elsewhere" }),
      item({ id: "m", kind: "manual", title: "Plan: x", origin_root: root }),
    ];
    assert.deepEqual(
      palByPriority(items, root).map((i) => i.id),
      ["m", "w-old", "w-new", "f", "w-other"],
    );
    assert.deepEqual(
      items.map((i) => i.id),
      ["w-other", "w-new", "w-old", "f", "m"],
      "the input is not reordered",
    );
  });

  it("orders by group and age alone when no folder is given (--global)", () => {
    const items = [
      item({ id: "b", title: "a: warn", origin_root: "/p" }),
      item({ id: "a", title: "a: warn", origin_root: "/q" }),
    ];
    assert.deepEqual(
      palByPriority(items).map((i) => i.id),
      ["a", "b"],
    );
  });
});
