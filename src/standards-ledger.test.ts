import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { byKey, diffCommit, prNumber, readLedger } from "./standards-ledger.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function baseline(complexity: string[], sizeMetrics: string[]): string {
  const categories = { standards: { complexity_metrics: complexity, size_metrics: sizeMetrics } };
  return JSON.stringify({ version: 1, generated: "x", categories }, null, 2) + "\n";
}

describe("standards ledger", () => {
  it("pairs a removed and an added value of one key as a raise or a lowering", () => {
    const result = diffCommit({
      commit: { sha: "a", date: "2026-12-01", subject: "s" },
      lines: [
        '-        "src/a.ts|lines=708",',
        '+        "src/a.ts|lines=710",',
        '-        "id:f|ccn=20|length=90",',
        '+        "id:f|ccn=18|length=90"',
        '+        "src/new.ts|lines=650",',
        '-        "src/a.ts|src/b.ts",',
        '+  "generated": "2026-12-01",',
      ],
    });
    assert.deepEqual(
      result.changes.map(({ key, direction, from, to }) => [key, direction, from, to]),
      [
        ["src/a.ts|lines", "raise", 708, 710],
        ["id:f|ccn", "lowering", 20, 18],
      ],
    );
    assert.equal(result.added, 1);
    assert.equal(result.removed, 1);
  });

  it("reads PR numbers from merge and squash subjects only", () => {
    assert.equal(prNumber("Merge pull request #921 from sandstream/fix/x"), 921);
    assert.equal(prNumber("feat: thing (#44)"), 44);
    assert.equal(prNumber("chore(baseline): allow #3 lines"), undefined);
  });

  it("reads every raise and lowering from git history, with the PR that merged it", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-ledger-"));
    try {
      const env = { ...process.env, HOME: root, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "" };
      const git = (...args: string[]) =>
        execFileSync(
          "git",
          ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false", ...args],
          { cwd: root, env, encoding: "utf8" },
        );
      const file = join(root, ".kit-baseline.json");
      git("init", "-q", "-b", "main");
      writeFileSync(file, baseline(["id:f|ccn=20|length=90"], ["src/a.ts|lines=708"]));
      git("add", ".");
      git("commit", "-q", "-m", "first freeze");
      git("checkout", "-q", "-b", "topic");
      writeFileSync(file, baseline(["id:f|ccn=20|length=90"], ["src/a.ts|lines=710"]));
      git("commit", "-q", "-am", "chore(baseline): allow src/a.ts 710 lines");
      git("checkout", "-q", "main");
      git("merge", "-q", "--no-ff", "topic", "-m", "Merge pull request #7 from o/topic");
      writeFileSync(file, baseline(["id:f|ccn=17|length=90"], ["src/a.ts|lines=710"]));
      git("commit", "-q", "-am", "refactor f (#8)");

      const ledger = await readLedger(root);
      assert.equal(ledger.raises, 1);
      assert.equal(ledger.lowerings, 1);
      assert.equal(ledger.commits, 3);
      assert.equal(ledger.added, 3);
      const keys = byKey(ledger.changes);
      const size = keys.get("src/a.ts|lines")?.[0];
      assert.deepEqual(
        [size?.from, size?.to, size?.pr, size?.subject],
        [708, 710, 7, "chore(baseline): allow src/a.ts 710 lines"],
      );
      const ccn = keys.get("id:f|ccn")?.[0];
      assert.deepEqual([ccn?.direction, ccn?.from, ccn?.to, ccn?.pr], ["lowering", 20, 17, 8]);
    } finally {
      rmTemp(root);
    }
  });
});
