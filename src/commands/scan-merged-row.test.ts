/**
 * A merged `kit scan` row must not read as independent confirmations.
 *
 * kit merges findings by advisory id (`dedupKey`), so a row that names several scanners is one
 * advisory record that each of them reported, often from a shared feed. kit-research
 * `lean-kernel-checker-diversity-vs-kit` measured the old `[grype+snyk]` bracket reading as
 * corroboration when it is not.
 */
import assert from "node:assert/strict";
import { it } from "node:test";
import { rmTemp } from "../temp-cleanup.test-support.js";
import { makeFixture, scan, toml, tool } from "./scan.test-support.js";

const ANSI = /\x1b\[[0-9;]*m/g;

function sarifFor(driver: string): string {
  return JSON.stringify({
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: driver,
            rules: [{ id: "CVE-2026-0001", properties: { "security-severity": "5.0" } }],
          },
        },
        results: [
          { ruleId: "CVE-2026-0001", level: "warning", message: { text: "lodash CVE-2026-0001" } },
        ],
      },
    ],
  });
}

it(
  "a row two scanners reported names the shared advisory id, not two confirmations",
  { skip: process.platform === "win32" ? "fake tools are /bin/sh scripts (POSIX only)" : false },
  async () => {
    const f = makeFixture();
    try {
      toml(f, '[scan]\ndelegates = ["grype", "snyk"]\n');
      tool(f, "grype", `echo '${sarifFor("grype")}'`);
      tool(f, "snyk", `echo '${sarifFor("snyk")}'`);
      const r = await scan(f, [], { SNYK_TOKEN: "t" });
      const out = r.stdout.replace(ANSI, "");
      assert.doesNotMatch(out, /\[(grype\+snyk|snyk\+grype)\]/, out);
      assert.match(
        out,
        /\n {2}MEDIUM {3}[^\n]*CVE-2026-0001[^\n]* {2}\[(grype, snyk|snyk, grype): same advisory id, not independent confirmations\]\n/,
        out + r.stderr,
      );
    } finally {
      await rmTemp(f.dir);
    }
  },
);
