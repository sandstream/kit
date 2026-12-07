import { expect, test } from "claude-code/testing";

import {
  bandChips,
  bandNotes,
  hasFeature,
  secLabel,
  summarizeCheckOutput,
} from "../hooks/register";
import type { KitImages, KitSecurity, KitUpstream } from "../types";

const row = { name: "x", status: "pass" as const, detail: "" };
const SEC_FAIL: KitSecurity = { state: "fail", at: 0, failed: ["secrets", "deps"], rows: [row] };
const SEC_PASS: KitSecurity = { state: "pass", at: 0, warns: 0, rows: [row] };
const UP_WARN: KitUpstream = {
  state: "ok",
  at: 0,
  current: 1,
  lines: [{ key: "a", text: "Convex 1.45.0 → 1.48.0", level: "warn" }],
};
const UP_FAIL: KitUpstream = {
  state: "ok",
  at: 0,
  current: 1,
  lines: [{ key: "n", text: "Node.js is end of life", level: "fail" }],
};
const IMG_IDLE: KitImages = { state: "idle" };
const IMG_CRIT: KitImages = {
  state: "done",
  at: 0,
  runs: [],
  findings: [{ name: "CVE-1", severity: "critical", images: ["alpine:3.12"] }],
};
const base = {
  sec: SEC_PASS,
  up: { state: "idle" } as KitUpstream,
  img: IMG_IDLE,
  gaps: 0,
  actions: 0,
  update: false,
};
const keys = (i: Parameters<typeof bandChips>[0]) => bandChips(i).map((c) => c.key);

test("a failing security gate comes before a behind upstream, gaps and actions", () => {
  expect(keys({ ...base, sec: SEC_FAIL, up: UP_WARN, gaps: 5, actions: 2 })).toEqual([
    "security",
    "upstream",
    "gaps",
    "actions",
  ]);
});

test("an end-of-life runtime or a critical image finding outranks plain gaps", () => {
  expect(keys({ ...base, up: UP_FAIL, gaps: 5 })).toEqual(["upstream", "gaps", "security"]);
  expect(keys({ ...base, img: IMG_CRIT, gaps: 5 })).toEqual(["images", "gaps", "security"]);
});

test("a clean security run is the least urgent chip, and an idle one is no chip", () => {
  expect(keys({ ...base, gaps: 5 })).toEqual(["gaps", "security"]);
  expect(keys({ ...base, sec: { state: "idle" }, gaps: 1 })).toEqual(["gaps"]);
});

test("each chip carries its level", () => {
  expect(bandChips({ ...base, sec: SEC_FAIL, gaps: 1 }).map((c) => [c.key, c.level])).toEqual([
    ["security", "fail"],
    ["gaps", "warn"],
  ]);
});

test("what is only information is a note, not a chip", () => {
  const sec: KitSecurity = { state: "unmanaged" };
  expect(keys({ ...base, sec })).toEqual([]);
  expect(bandNotes({ sec, up: { state: "unavailable" }, img: { state: "none" } })).toEqual([
    "no .kit.toml in this folder",
    "this kit has no `kit upstream` (version watch)",
    "no image to scan (list one under [scan].images)",
  ]);
  expect(bandNotes({ sec: SEC_PASS, up: UP_WARN, img: IMG_IDLE })).toEqual([]);
});

test("the security label is short and leaves the names and the reason to the fold-out", () => {
  expect(secLabel(SEC_PASS, 30 * 60_000)).toBe("✓ security");
  expect(secLabel({ ...SEC_PASS, warns: 1 }, 30 * 60_000)).toBe("✓ security (1 warn)");
  expect(secLabel(SEC_FAIL, 0)).toBe("✗ security: 2 failed");
  expect(
    secLabel({ state: "error", at: 0, reason: "could not read the kit check report" }, 0),
  ).toBe("⚠ security: no report");
});

test('kit check in a folder without .kit.toml is "unmanaged", not an unreadable report', () => {
  const text = "Error: .kit.toml not found in /x/y\nCreate a .kit.toml to define your project.\n";
  expect(summarizeCheckOutput(text, 5)).toEqual({ state: "unmanaged" });
});

test("output that is neither rows nor the .kit.toml error is an error that quotes the first line", () => {
  const s = summarizeCheckOutput("\u001b[31mboom: disk full\u001b[0m\nsecond line\n", 5);
  expect(s).toEqual({ state: "error", at: 5, reason: "kit said: boom: disk full" });
});

test("a feature is offered only when the kit lists it", () => {
  expect(hasFeature({ text: "t", features: ["upstream"] }, "upstream")).toBe(true);
  expect(hasFeature({ text: "t", features: ["upstream"] }, "image-scan")).toBe(false);
  expect(hasFeature({ text: "t" }, "upstream")).toBe(false);
  expect(hasFeature(null, "upstream")).toBe(false);
  expect(hasFeature({ text: "t", features: "upstream" as never }, "upstream")).toBe(false);
});
