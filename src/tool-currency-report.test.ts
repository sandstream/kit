/**
 * `kit check` warns about CLIs that are behind, from the report `kit tools list --latest` leaves.
 * infisical sat at 0.43.96 with 0.45.19 out and `kit check` said nothing about it.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  checkToolCurrency,
  readCurrencyReport,
  reportFromFacts,
  reportPath,
  ttlMs,
  writeCurrencyReport,
  type CurrencyDeps,
  type CurrencyReport,
} from "./tool-currency-report.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const DAY = 86_400_000;
const NOW = Date.UTC(2026, 11, 10);

const infisical = {
  name: "infisical",
  installed: "0.43.96",
  latest: "0.45.19",
  path: "/bin/infisical",
  source: "mise",
};

function deps(report: CurrencyReport | null, over: Partial<CurrencyDeps> = {}) {
  const calls = { refresh: 0, versionOf: [] as string[] };
  const d: CurrencyDeps = {
    now: () => NOW,
    ttlMs: DAY,
    offline: false,
    read: () => report,
    versionOf: async (p) => {
      calls.versionOf.push(p);
      return "0.43.96";
    },
    refresh: () => {
      calls.refresh++;
    },
    ...over,
  };
  return { d, calls };
}

describe("checkToolCurrency", () => {
  it("warns about a tool that is still behind, with the update rule and the command", async () => {
    const { d, calls } = deps({ at: NOW - 3_600_000, checked: 12, behind: [infisical] });
    const rows = await checkToolCurrency(d);
    assert.equal(rows.length, 1);
    assert.equal(rows[0].name, "tool currency: infisical");
    assert.equal(rows[0].status, "warn");
    assert.match(rows[0].detail, /infisical 0\.43\.96 is behind 0\.45\.19 \(installed by mise/);
    assert.match(rows[0].suggestion ?? "", /at least 14 days old.*mise use -g infisical@<version>/);
    assert.deepEqual(calls.versionOf, ["/bin/infisical"]);
    assert.equal(calls.refresh, 0, "a fresh report starts no lookup");
  });

  it("drops the row once the tool was updated after the lookup", async () => {
    const { d } = deps(
      { at: NOW - 3_600_000, checked: 12, behind: [infisical] },
      { versionOf: async () => "0.45.19" },
    );
    const rows = await checkToolCurrency(d);
    assert.deepEqual(
      rows.map((r) => [r.name, r.status]),
      [["tool currency", "pass"]],
    );
    assert.match(rows[0].detail, /12 tool\(s\) current as of 2026-12-09/);
  });

  it("leaves out tools declared in [tools] and tools that no longer run", async () => {
    const gone = { ...infisical, name: "gh", path: "/bin/gh" };
    const { d } = deps(
      { at: NOW, checked: 2, behind: [infisical, gone] },
      { versionOf: async (p) => (p === "/bin/gh" ? null : "0.43.96") },
    );
    assert.deepEqual(
      (await checkToolCurrency(d, new Set(["infisical"]))).map((r) => r.status),
      ["pass"],
    );
  });

  it("starts a background lookup when the report is missing, and says it has not looked yet", async () => {
    const { d, calls } = deps(null);
    const rows = await checkToolCurrency(d);
    assert.equal(calls.refresh, 1);
    assert.equal(rows[0].status, "skip");
    assert.match(rows[0].detail, /not looked up yet/);
  });

  it("starts a background lookup when the report is stale, and still reports what it holds", async () => {
    const { d, calls } = deps({ at: NOW - 2 * DAY, checked: 5, behind: [infisical] });
    const rows = await checkToolCurrency(d);
    assert.equal(calls.refresh, 1);
    assert.equal(rows[0].status, "warn");
  });

  it("looks nothing up and reads nothing in air-gap posture", async () => {
    let read = 0;
    const { d, calls } = deps(null, {
      offline: true,
      read: () => {
        read++;
        return null;
      },
    });
    const rows = await checkToolCurrency(d);
    assert.equal(read, 0);
    assert.equal(calls.refresh, 0);
    assert.equal(rows[0].status, "skip");
  });
});

describe("the currency report on disk", () => {
  it("keeps only tools that are behind, and counts every tool it compared", () => {
    const report = reportFromFacts(
      [
        {
          name: "infisical",
          path: "/bin/infisical",
          provenance: { source: "mise" },
          currency: { drift: "behind", installed: "0.43.96", latest: "0.45.19" },
        },
        {
          name: "gh",
          path: "/bin/gh",
          provenance: { source: "brew" },
          currency: { drift: "current" },
        },
        { name: "kubectl", path: null, provenance: null },
      ],
      NOW,
    );
    assert.deepEqual(report, { at: NOW, checked: 2, behind: [infisical] });
  });

  it("round-trips through the file, and reads a damaged file as missing", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-tool-currency-"));
    try {
      const path = reportPath(dir, { KIT_AUDIT_ANCHOR_DIR: dir });
      const report = { at: NOW, checked: 1, behind: [infisical] };
      writeCurrencyReport(report, path);
      assert.deepEqual(readCurrencyReport(path), report);
      writeFileSync(path, "{not json");
      assert.equal(readCurrencyReport(path), null);
      writeFileSync(path, JSON.stringify({ at: NOW, behind: [{ name: "x" }] }));
      assert.deepEqual(readCurrencyReport(path), { at: NOW, checked: 0, behind: [] });
    } finally {
      rmTemp(dir);
    }
  });

  it("takes its TTL from KIT_TOOL_LATEST_TTL_H, as the latest-version cache does", () => {
    assert.equal(ttlMs({}), DAY);
    assert.equal(ttlMs({ KIT_TOOL_LATEST_TTL_H: "2" }), 2 * 3_600_000);
    assert.equal(ttlMs({ KIT_TOOL_LATEST_TTL_H: "nonsense" }), DAY);
  });
});
