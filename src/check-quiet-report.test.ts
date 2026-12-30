import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { printQuietRows, printStepTimings } from "./check-quiet-report.js";
import type { JsonCheck } from "./cli-checks-shared.js";

function capture(fn: () => void): string {
  const lines: string[] = [];
  const orig = console.log;
  console.log = (...args: unknown[]) => {
    lines.push(args.map(String).join(" "));
  };
  try {
    fn();
  } finally {
    console.log = orig;
  }
  return lines.join("\n").replace(/\x1b\[[0-9;]*m/g, "");
}

const row = (
  name: string,
  status: JsonCheck["status"],
  category = "security",
  detail = `${name} detail`,
): JsonCheck => ({ name, status, category, detail });

describe("printQuietRows", () => {
  it("prints failures, then warnings, and no passing row", () => {
    const text = capture(() =>
      printQuietRows([
        row("w1", "warn"),
        row("p1", "pass"),
        row("f1", "fail"),
        row("s1", "skip"),
        row("s2", "skip"),
      ]),
    );
    assert.ok(text.indexOf("Failures (1)") < text.indexOf("Warnings (1)"), text);
    assert.ok(text.indexOf("f1") < text.indexOf("w1"), text);
    assert.doesNotMatch(text, /p1/, "a passing row is hidden");
    assert.doesNotMatch(text, /s1|s2/, "a skipped row is counted, not listed");
    assert.match(text, /^2 checks could not run here — `kit check --verbose` lists them$/m);
  });

  it("collapses rows of one category that say the same thing", () => {
    const text = capture(() =>
      printQuietRows([
        row("trivy", "fail", "tools", "not installed"),
        row("scc", "fail", "tools", "not installed"),
        row("node", "fail", "tools", "installed 16"),
      ]),
    );
    assert.match(text, /Failures \(3\)/);
    assert.match(text, /✗ Tools {2}2: trivy, scc {2}not installed/);
    assert.match(text, /✗ Tools {2}node {2}installed 16/);
  });

  it("keeps a row's files and its remedy", () => {
    const text = capture(() =>
      printQuietRows([
        { ...row("secrets scan", "warn"), files: ["a.ts", "b.ts"], suggestion: "rotate it" },
      ]),
    );
    assert.match(text, /• a\.ts\n.*• b\.ts\n.*rotate it/);
  });

  it("prints nothing when every row passed", () => {
    assert.equal(
      capture(() => printQuietRows([row("a", "pass")])),
      "",
    );
  });

  it("says one check, not 1 checks", () => {
    assert.match(
      capture(() => printQuietRows([row("a", "skip")])),
      /^1 check could not run/m,
    );
  });
});

describe("printStepTimings", () => {
  it("prints timings slowest first and prints nothing when empty", () => {
    assert.equal(
      capture(() => printStepTimings([])),
      "",
    );
    const text = capture(() =>
      printStepTimings([
        { label: "tools", ms: 250 },
        { label: "security", ms: 12_340 },
        { label: "hooks", ms: 80 },
      ]),
    );
    assert.match(text, /^Timings \(slowest first\)/m);
    assert.ok(text.indexOf("security") < text.indexOf("tools"), text);
    assert.ok(text.indexOf("tools") < text.indexOf("hooks"), text);
    assert.match(text, /12\.34s/);
  });
});
