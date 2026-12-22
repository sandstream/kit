import { it } from "node:test";
import assert from "node:assert/strict";
import { compareReviews } from "./review-compare.js";

const head = "a".repeat(40);
const issue = {
  file: "src/app.ts",
  line: 5,
  pattern: "label",
  severity: "high",
  scenario: "No label",
  evidence: "Inspected the form",
};
const first = {
  schema: "kit-review-input/v1",
  head,
  focus: "design",
  harness: "a",
  model: "m1",
  inspected: "Form",
  limits: [],
  findings: [issue],
};
const second = { ...first, harness: "b", model: "m2" };
const run = (...rows: unknown[]) =>
  compareReviews(rows.map((row) => JSON.stringify(row)).join("\r\n"), head);

it("preserves disagreement, limits and distinct issues on one line without a verdict", () => {
  const result = run(first, {
    ...second,
    limits: ["No browser"],
    costUsd: 0,
    findings: [
      { ...issue, severity: "low" },
      { ...issue, pattern: "contrast" },
    ],
  });
  assert.equal(result.shared, 1);
  assert.equal(result.single, 1);
  assert.equal(result.distinctModels, 2);
  assert.equal(result.sources[1].costUsd, 0);
  assert.equal(result.limited, true);
  assert.equal(result.verification, "unverified");
  assert.deepEqual(
    result.findings[0].observations.map((o) => o.severity),
    ["high", "low"],
  );
});
it("counts the same model once and keeps empty reviews", () => {
  const result = run(first, { ...second, model: first.model, findings: [] });
  assert.equal(result.distinctModels, 1);
  assert.equal(result.sources[1].reported, 0);
  assert.equal(result.shared, 0);
});
it("rejects stale, mixed, duplicate or malformed evidence", () => {
  for (const bad of [
    { head: "b".repeat(40) },
    { focus: "security" },
    { model: "" },
    { inspected: " " },
    { verdict: "pass" },
    { findings: [issue, issue] },
  ]) {
    assert.throws(() => run(first, { ...second, ...bad }));
  }
  for (const bad of [
    { line: 0 },
    { file: "../x" },
    { file: "C:/x" },
    { file: "/x" },
    { evidence: " " },
    { severity: "sure" },
  ]) {
    assert.throws(() => run({ ...first, findings: [{ ...issue, ...bad }] }));
  }
  assert.throws(() => run(first, first), /Duplicate/);
  assert.throws(() => compareReviews("", head), /Invalid JSON/);
  assert.throws(
    () => compareReviews(JSON.stringify(first) + "\nsecret", head),
    /^Error: Invalid JSON on line 2$/,
  );
});

it("reads JSON Lines through the CLI and refuses stale evidence and receipt flags", async () => {
  const { spawnSync, execFileSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const cli = fileURLToPath(new URL("./cli.js", import.meta.url));
  const revision = execFileSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  const compare = (input: string, ...flags: string[]) =>
    spawnSync(process.execPath, [cli, "review", "compare", "--json", ...flags], {
      encoding: "utf8",
      input,
      timeout: 30000,
    });
  const input = JSON.stringify({ ...first, head: revision });
  const result = compare(input);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).verification, "unverified");
  assert.match(compare(JSON.stringify(first)).stderr, /match HEAD/);
  assert.match(compare(input, "--receipt").stderr, /Usage/);
  assert.match(compare("x".repeat(1024 * 1024 + 1)).stderr, /exceeds/);
});
