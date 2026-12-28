import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { openCoverageModule } from "./module.js";
import { cmdCoverage } from "../commands/coverage.js";
import { standardsFromRuns } from "../usage-report.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

function withCapturedConsole(fn: () => Promise<void> | void): Promise<string> {
  const lines: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...args: unknown[]) => void lines.push(args.join(" "));
  console.error = (...args: unknown[]) => void lines.push(args.join(" "));
  return Promise.resolve()
    .then(fn)
    .finally(() => {
      console.log = origLog;
      console.error = origErr;
    })
    .then(() => lines.join("\n"));
}

describe("coverage module boundary", () => {
  it("opens ready with registered standards and evaluates asvs + descriptor reports", () => {
    const mod = openCoverageModule();
    assert.equal(mod.status, "ready");
    assert.ok(mod.standardKeys.includes("asvs"));
    assert.ok(mod.standardKeys.includes("llm-top10"));
    assert.ok(mod.standardKeys.includes("ssdf"));
    assert.equal(mod.getStandard("asvs")?.kind, "asvs");
    assert.equal(mod.getStandard("nonexistent"), undefined);
    assert.equal(mod.isStandardEnabled("asvs", ["asvs"]), true);
    assert.equal(mod.isStandardEnabled("llm-top10", ["asvs"]), false);

    const asvs = mod.evaluate("asvs");
    assert.ok(asvs);
    assert.ok(asvs.summary.total > 0);
    assert.match(asvs.text, /evidence map, not a compliance attestation/i);

    const llm = mod.evaluate("llm-top10");
    assert.ok(llm);
    assert.equal(llm.key, "llm-top10");
    assert.equal(llm.summary.total, 10);
  });

  it("distinguishes verified, failing, and unrun backing checks", () => {
    const mod = openCoverageModule();
    assert.equal(mod.status, "ready");
    const evalPass = mod.evaluate("asvs", [
      {
        category: "secrets",
        name: "secrets scan",
        status: "pass",
        detail: "clean",
      },
    ]);
    assert.ok(evalPass);
    assert.equal(typeof evalPass.summary.autoVerified, "number");
    assert.equal(typeof evalPass.summary.autoFailing, "number");
    assert.equal(typeof evalPass.summary.autoUnrun, "number");
    assert.ok((evalPass.summary.autoUnrun ?? 0) > 0);

    const evalFail = mod.evaluate("asvs", [
      {
        category: "secrets",
        name: "secrets scan",
        status: "fail",
        detail: "finding",
      },
    ]);
    assert.ok(evalFail);
    assert.ok((evalFail.summary.autoFailing ?? 0) > 0);
  });

  it("returns explicit missing status when the loader fails", () => {
    const mod = openCoverageModule({
      loader: () => {
        throw new Error("coverage mappings package not installed");
      },
    });
    assert.deepEqual(mod, {
      status: "missing",
      reason: "coverage mappings package not installed",
    });
  });

  it("cmdCoverage reports missing mappings loudly in text and json modes", async () => {
    const missing = openCoverageModule({
      loader: () => {
        throw new Error("mappings absent");
      },
    });
    const argv0 = process.argv;
    const exitCode0 = process.exitCode;
    try {
      process.argv = ["node", "kit", "coverage", "--standard=asvs"];
      let ok = true;
      const text = await withCapturedConsole(async () => {
        ok = await cmdCoverage({ coverageModule: missing });
      });
      assert.equal(ok, false);
      assert.equal(process.exitCode, 1);
      assert.match(text, /coverage mappings unavailable: mappings absent/);

      process.exitCode = exitCode0;
      process.argv = ["node", "kit", "coverage", "--standard=asvs", "--json"];
      const jsonText = await withCapturedConsole(async () => {
        ok = await cmdCoverage({ coverageModule: missing });
      });
      assert.equal(ok, false);
      assert.equal(process.exitCode, 1);
      assert.deepEqual(JSON.parse(jsonText), {
        status: "missing",
        reason: "mappings absent",
        standards: [],
      });
    } finally {
      process.argv = argv0;
      process.exitCode = exitCode0;
    }
  });

  it("standardsFromRuns reports missing mappings instead of an empty run", () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-cov-usage-"));
    try {
      const runsDir = join(dir, ".kit", "runs");
      mkdirSync(runsDir, { recursive: true });
      writeFileSync(
        join(runsDir, "check-1700000000000.json"),
        JSON.stringify({
          security: [{ category: "secrets", name: "secrets scan", status: "pass", detail: "ok" }],
        }),
        "utf-8",
      );

      const missing = openCoverageModule({
        loader: () => {
          throw new Error("mappings absent");
        },
      });
      const missingFacts = standardsFromRuns(dir, { coverageModule: missing });
      assert.equal(missingFacts.missing, "mappings absent");
      assert.equal(missingFacts.standards.length, 0);

      const readyFacts = standardsFromRuns(dir);
      assert.equal(readyFacts.missing, undefined);
      assert.ok(readyFacts.standards.length >= 5);
    } finally {
      rmTemp(dir);
    }
  });
});
