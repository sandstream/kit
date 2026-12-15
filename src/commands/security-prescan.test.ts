import assert from "node:assert/strict";
import { mkdtempSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { runCli } from "../cli-run.test-support.js";
import { writePrescanReportPair } from "../security-prescan-coverage-io.js";
import type { PrescanFinding } from "../security-prescan.js";

it("reports Gitleaks absence separately and requires both saved coverage files", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-prescan-compare-command-"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 3 }));
  const baseline = join(root, "first.jsonl");
  const latest = join(root, "second.jsonl");
  const witness = { repo: root, scope: "a".repeat(64), history: "b".repeat(64) };
  const time = "2026-06-09T00:01:00.000Z";
  const finding: PrescanFinding = {
    timestamp: time,
    repo: root,
    category: "secret-leak",
    severity: "critical",
    detail: "Synthetic history finding",
    evidenceStatus: "complete",
    findingSources: [
      {
        severity: "critical",
        revision: "c".repeat(40),
        evidence: {
          status: "located",
          locations: [{ file: "notes.txt", line: 2, pattern: "fixture-marker" }],
        },
      },
    ],
  };
  await writePrescanReportPair(baseline, JSON.stringify(finding) + "\n", [witness], time);
  const proof = await writePrescanReportPair(latest, "\n", [witness], "2026-06-09T00:02:00.000Z");
  assert.ok(proof);
  const run = (format: string) =>
    runCli(["security", "prescan-diff", baseline, latest, `--format=${format}`], root, {
      HOME: root,
      USERPROFILE: root,
      KIT_NO_UPDATE_CHECK: "1",
      NO_COLOR: "1",
    });
  const text = await run("text");
  assert.equal(text.exitCode, 0, text.stderr);
  assert.match(text.stdout, /Absent from comparable scan/);
  assert.doesNotMatch(text.stdout, /Resolved since baseline/);
  const comparable = await run("json");
  assert.equal(comparable.exitCode, 0, comparable.stderr);
  assert.deepEqual(JSON.parse(comparable.stdout).removed, [finding]);
  unlinkSync(proof);
  const unverified = await run("json");
  assert.equal(unverified.exitCode, 1, unverified.stderr);
  assert.deepEqual(JSON.parse(unverified.stdout).unverified, [finding]);
});
