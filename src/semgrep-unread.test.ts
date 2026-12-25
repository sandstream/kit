/** The source files Semgrep did not really read (kit-research vypr-vyql-vs-kit). */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  describeUnread,
  semgrepRuleLanguages,
  unreadSentence,
  unreadSource,
} from "./semgrep-unread.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** Semgrep 1.187.0's own table, cut to three rows. */
const TABLE = `
  Language      Rules   Files          Origin      Rules
 ─────────────────────────────        ───────────────────
  <multilang>      48      16          Community    1074
  python          243       1
  ts              163       2

 Scan Summary
`;

describe("Semgrep's unread source files", () => {
  it("reads the languages with rules from the status table, or says it cannot", () => {
    assert.deepEqual([...semgrepRuleLanguages(TABLE)!], ["<multilang>", "python", "ts"]);
    assert.equal(semgrepRuleLanguages("Scanning 3 files"), null);
  });

  it("splits files that were not read from files without a rule for their language", () => {
    const tracked = [
      "a.py",
      "big.py",
      "m.dart",
      "README.md",
      "test/x.py",
      "b.spec.ts",
      "c.mts",
      "jq.min.js",
    ];
    const found = unreadSource(tracked, ["./a.py", "m.dart", "c.mts"], semgrepRuleLanguages(TABLE));
    assert.deepEqual(found, { notRead: ["big.py"], noRules: ["m.dart"] });
    assert.match(describeUnread(found), /not read: 1 \.py .*general text rules: 1 \.dart$/);
    assert.equal(describeUnread(unreadSource(["a.py"], ["a.py"], null)), "");
  });

  it("asks git for the files, and stays silent when a source is missing", async () => {
    const root = mkdtempSync(join(tmpdir(), "kit-unread-"));
    const stdout = JSON.stringify({ paths: { scanned: ["a.py"] } });
    try {
      assert.equal(await unreadSentence(root, { stdout, stderr: TABLE }), "");
      execFileSync("git", ["init", "-q"], { cwd: root });
      for (const f of ["a.py", "b.kt"]) writeFileSync(join(root, f), "x\n");
      execFileSync("git", ["add", "."], { cwd: root });
      assert.match(await unreadSentence(root, { stdout, stderr: TABLE }), /not read: 1 \.kt/);
      assert.equal(await unreadSentence(root, { stdout: "no json" }), "");
    } finally {
      rmTemp(root);
    }
  });
});
