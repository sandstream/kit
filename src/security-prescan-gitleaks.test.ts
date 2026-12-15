import assert from "node:assert/strict";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { it } from "node:test";
import { collectPreparedGitleaksReport, runGitleaksPrescan } from "./security-prescan-gitleaks.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const repo = "fixture-checkout";
const revision = "a".repeat(40);
const marker = {
  File: "docs/note with space.txt",
  StartLine: 3,
  RuleID: "fixture-marker",
  Commit: revision,
  Match: "FIXTURE_MATCH",
  Secret: "FIXTURE_VALUE",
  Author: "FIXTURE_AUTHOR",
};
const exec = (exitCode: number, fields: Partial<ExecResult> = {}): ExecResult => ({
  exitCode,
  ok: exitCode === 0,
  stdout: "FIXTURE_STDOUT",
  stderr: "FIXTURE_STDERR",
  ...fields,
});

async function resultFor(text: string | Buffer | undefined, outcome: "findings" | ExecResult) {
  let report: string | undefined;
  const result = await runGitleaksPrescan(repo, async (args, cwd) => {
    assert.equal(cwd, resolve(repo));
    assert.equal(args[0], "detect");
    assert.equal(args[args.indexOf("--source") + 1], resolve(repo));
    assert.equal(args[args.indexOf("--report-format") + 1], "json");
    assert.ok(args.includes("--redact=100"));
    report = args[args.indexOf("--report-path") + 1];
    assert.ok(isAbsolute(report));
    if (text !== undefined) writeFileSync(report, text);
    return outcome === "findings" ? exec(Number(args[args.indexOf("--exit-code") + 1])) : outcome;
  });
  assert.ok(report);
  assert.equal(existsSync(dirname(report)), false);
  assert.doesNotMatch(JSON.stringify(result), /FIXTURE_(?:MATCH|VALUE|AUTHOR|STDOUT|STDERR)/);
  return result;
}

it("keeps only reported source metadata with a valid finding exit", async () => {
  assert.deepEqual(await resultFor(JSON.stringify([marker]), "findings"), {
    status: "complete",
    findingSources: [
      {
        severity: "critical",
        revision,
        evidence: {
          status: "located",
          locations: [{ file: marker.File, line: 3, pattern: marker.RuleID }],
        },
      },
    ],
  });
});

it("requires both a clean exit and an explicit empty report", async () => {
  assert.deepEqual(await resultFor("[]", exec(0)), {
    status: "complete-empty",
    findingSources: [],
  });
  assert.equal((await resultFor(undefined, exec(0))).status, "missing");
  assert.equal((await resultFor("[", exec(0))).status, "malformed");
  assert.equal((await resultFor(Buffer.from([0xff]), exec(0))).status, "malformed");
  assert.equal((await resultFor("[]", "findings")).status, "partial");
  assert.equal((await resultFor(undefined, "findings")).status, "missing");
  assert.equal((await resultFor("[]", exec(1))).status, "unavailable");
  assert.equal((await resultFor(undefined, exec(1))).status, "unavailable");
});

it("rejects an oversized native report before attempting to parse it", async () => {
  const result = await resultFor(Buffer.alloc(8 * 1024 * 1024 + 1, " "), exec(0));
  assert.equal(result.status, "malformed");
  assert.deepEqual(result.findingSources, []);
});

it("rejects ambiguous JSON coordinates", async () => {
  const ambiguous = JSON.stringify([marker]).replace(
    '"StartLine":3',
    '"StartLine":1,"StartLine":3',
  );
  const result = await resultFor(ambiguous, "findings");
  assert.equal(result.status, "malformed");
  assert.deepEqual(result.findingSources, []);
});

it("retains valid label evidence from a mixed report without publishing unsafe coordinates", async () => {
  const report = JSON.stringify([
    marker,
    { ...marker, File: "../hidden.txt", StartLine: 0, Commit: "invalid" },
    { ...marker, File: "C:\\private\\hidden.txt", StartLine: 7, Commit: revision },
    { ...marker, RuleID: "UNSAFE DISPLAY", StartLine: Number.MAX_SAFE_INTEGER + 1 },
    { ...marker, Commit: "unknown" },
    { Message: "FIXTURE_VALUE" },
  ]);
  const result = await resultFor(report, "findings");
  assert.equal(result.status, "partial");
  assert.equal(result.findingSources.length, 5);
  assert.deepEqual(
    result.findingSources.slice(1).map(({ evidence }) => evidence),
    [
      { status: "missing", reported: [{ pattern: marker.RuleID }] },
      { status: "missing", reported: [{ pattern: marker.RuleID }] },
      { status: "missing", reported: [{ file: marker.File }] },
      { status: "missing", reported: [{ file: marker.File, pattern: marker.RuleID }] },
    ],
  );
  assert.doesNotMatch(JSON.stringify(result), /hidden.txt|UNSAFE DISPLAY/);
});

it("preserves readable findings when execution is interrupted or disagrees with the report", async () => {
  const raw = JSON.stringify([marker]);
  for (const execution of [
    exec(0),
    exec(1),
    exec(1, { timedOut: true }),
    exec(1, { truncated: true }),
  ]) {
    const result = await resultFor(raw, execution);
    assert.equal(result.status, "partial");
    assert.equal(result.findingSources.length, 1);
  }
});

it("retains private positive evidence when the comparison cannot be confirmed", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-gitleaks-comparison-report-"));
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 3 }));
  const report = join(root, "report.json");
  const prepared = {
    root,
    args: [],
    env: {},
    witness: { scope: "a".repeat(64), history: "b".repeat(64) },
    confirm: () => Promise.resolve(false),
  };
  const positive = () => {
    writeFileSync(report, JSON.stringify([marker]));
    return Promise.resolve(exec(21));
  };
  const result = await collectPreparedGitleaksReport(prepared, report, positive);
  assert.equal(result?.status, "partial");
  assert.equal(result.findingSources[0]?.revision, revision);
  assert.equal(result.comparisonWitness, undefined);
  const empty = () => {
    writeFileSync(report, "[]");
    return Promise.resolve(exec(0));
  };
  assert.equal(await collectPreparedGitleaksReport(prepared, report, empty), undefined);
  assert.deepEqual(
    (
      await collectPreparedGitleaksReport(
        { ...prepared, confirm: () => Promise.resolve(true) },
        report,
        empty,
      )
    )?.comparisonWitness,
    prepared.witness,
  );
});

it("identifies an executable absence without conflating other startup errors", async () => {
  const result = await resultFor(
    undefined,
    exec(1, { didNotStart: true, spawnErrorCode: "ENOENT" }),
  );
  assert.equal(result.status, "unavailable");
  assert.ok("missingTool" in result && result.missingTool);
  const refused = await resultFor(
    undefined,
    exec(1, { didNotStart: true, spawnErrorCode: "EACCES" }),
  );
  assert.equal(refused.status, "unavailable");
  assert.equal("missingTool" in refused, false);
});
