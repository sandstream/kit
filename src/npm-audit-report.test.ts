import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { runAudit } from "./advisory-baseline.js";
import { auditFixture } from "./audit-concurrency.test-support.js";
import { npmAuditGap, npmFindingSources, readNpmAuditReport } from "./npm-audit-report.js";
import type { ExecResult } from "./utils/execFileNoThrow.js";

const advisory = {
  url: "https://github.com/advisories/GHSA-2222-3333-4444",
  severity: "high",
  title: "Example",
};
const known = { name: "example", severity: "high", via: [advisory] };
const inherited = { name: "wrapper", severity: "high", via: ["example"] };

function doc(vulnerabilities: Record<string, unknown> = {}, high = 0) {
  return {
    auditReportVersion: 2,
    vulnerabilities,
    metadata: {
      vulnerabilities: { info: 0, low: 0, moderate: 0, high, critical: 0, total: high },
      dependencies: { prod: 3, total: 2 },
    },
  };
}

function withExit(exitCode: number): ExecResult {
  return { exitCode, ok: exitCode === 0, stdout: "", stderr: "" };
}

it("accepts explicit empty evidence with a successful audit exit", () => {
  const report = readNpmAuditReport(JSON.stringify(doc()));
  assert.equal(report.count, 0);
  assert.equal(npmAuditGap(report, withExit(0), "high"), undefined);
  assert.equal(npmAuditGap(report, withExit(1), "high")?.status, "unavailable");
});

for (const [text, expected] of [
  ["", "missing"],
  ["[]", "malformed"],
  ['{"message":"audit report missing"}', "malformed"],
  ['{"auditReportVersion":3}', "unsupported"],
  ['{"error":{"code":"E503"}}', "unavailable"],
  [JSON.stringify({ auditReportVersion: 2, metadata: doc().metadata }), "malformed"],
]) {
  it(`rejects incomplete input (${expected}): ${text || "empty"}`, () => {
    const report = readNpmAuditReport(text);
    assert.equal(npmAuditGap(report, withExit(0), "high")?.status, expected);
  });
}

it("accepts direct and inherited findings from a matching findings exit", () => {
  const report = readNpmAuditReport(JSON.stringify(doc({ example: known, wrapper: inherited }, 2)));
  assert.equal(report.count, 2);
  assert.equal(npmAuditGap(report, withExit(1), "high"), undefined);
  assert.equal(npmAuditGap(report, withExit(0), "high")?.status, "partial");
  assert.equal(npmAuditGap(report, withExit(2), "high")?.status, "partial");
});

it("retains exact package paths reported by npm", () => {
  const nodes = ["node_modules/example", "packages/web/node_modules/example"];
  const report = readNpmAuditReport(JSON.stringify(doc({ example: { ...known, nodes } }, 1)));
  assert.deepEqual(report.vulnerabilities.example.nodes, nodes);
});

it("locates all causes when npm identifies one matching installed node", () => {
  const node = "node_modules/example";
  const nodes = [node, node];
  const second = { ...advisory, url: "https://github.com/advisories/GHSA-2222-3333-5555" };
  const example = { ...known, nodes, via: [advisory, second] };
  const wrapper = { ...inherited, nodes: ["node_modules/wrapper"] };
  const report = readNpmAuditReport(JSON.stringify(doc({ example, wrapper }, 2)));
  const rows = new Map([
    [node, { name: "example", line: 4 }],
    ["node_modules/wrapper", { name: "wrapper", line: 6 }],
  ]);
  const file = "npm-shrinkwrap.json";
  const sources = npmFindingSources(report, file, rows);
  assert.deepEqual(
    sources.map(({ evidence }) => evidence),
    [
      { status: "located", locations: [{ file, line: 4, pattern: "GHSA-2222-3333-4444" }] },
      { status: "located", locations: [{ file, line: 4, pattern: "GHSA-2222-3333-5555" }] },
      { status: "located", locations: [{ file, line: 6, pattern: "example" }] },
    ],
  );
  assert.deepEqual(sources[2].via, ["example"]);
});

it("locates matching nodes for one cause and never borrows an unreported or wrong package row", () => {
  const first = "node_modules/example";
  const second = "node_modules/wrapper/node_modules/example";
  const wrong = "node_modules/alias";
  const unrelated = "packages/web/node_modules/example";
  const example = { ...known, nodes: [first, second, wrong] };
  const report = readNpmAuditReport(JSON.stringify(doc({ example }, 1)));
  const rows = new Map([
    [first, { name: "example", line: 4 }],
    [second, { name: "example", line: 7 }],
    [wrong, { name: "decoy", line: 8 }],
    [unrelated, { name: "example", line: 9 }],
  ]);
  const file = "package-lock.json";
  assert.deepEqual(npmFindingSources(report, file, rows)[0].evidence, {
    status: "located",
    locations: [
      { file, line: 4, pattern: "GHSA-2222-3333-4444" },
      { file, line: 7, pattern: "GHSA-2222-3333-4444" },
    ],
  });
});

it("keeps finding labels when nodes are ambiguous or malformed", () => {
  const first = "node_modules/example";
  const second = "node_modules/wrapper/node_modules/example";
  const rows = new Map([
    [first, { name: "example", line: 4 }],
    [second, { name: "example", line: 7 }],
  ]);
  const file = "package-lock.json";
  const extra = { ...advisory, url: "https://github.com/advisories/GHSA-2222-3333-5555" };
  for (const nodes of [
    [first, second],
    [first, "../outside"],
  ]) {
    const example = { ...known, nodes, via: [advisory, extra] };
    const report = readNpmAuditReport(JSON.stringify(doc({ example }, 1)));
    assert.equal(npmAuditGap(report, withExit(1), "high"), undefined);
    assert.deepEqual(npmFindingSources(report, file, rows), npmFindingSources(report, file));
  }
});

it("retains advisory IDs and the separate cause of an inherited npm finding", () => {
  const report = readNpmAuditReport(JSON.stringify(doc({ example: known, wrapper: inherited }, 2)));
  assert.deepEqual(npmFindingSources(report, "npm-shrinkwrap.json"), [
    {
      severity: "high",
      package: { ecosystem: "npm", name: "example" },
      evidence: {
        status: "missing",
        reported: [{ file: "npm-shrinkwrap.json", pattern: "GHSA-2222-3333-4444" }],
      },
    },
    {
      severity: "high",
      package: { ecosystem: "npm", name: "wrapper" },
      via: ["example"],
      evidence: { status: "missing", reported: [{ file: "npm-shrinkwrap.json" }] },
    },
  ]);
});

it("uses a registry advisory number when no supported URL identifies the advisory", () => {
  const via = [{ ...advisory, url: "https://registry.example/advisory/43", source: 43 }];
  const report = readNpmAuditReport(JSON.stringify(doc({ example: { ...known, via } }, 1)));
  assert.deepEqual(npmFindingSources(report)[0].evidence, {
    status: "missing",
    reported: [{ pattern: "npm-audit-43" }],
  });
});

it("retains known findings when metadata counts or advisory coverage are incomplete", () => {
  const invalid = readNpmAuditReport(JSON.stringify(doc({ example: known, wrapper: {} }, 1)));
  const wrongCount = readNpmAuditReport(JSON.stringify(doc({ example: known }, 0)));
  const dangling = readNpmAuditReport(JSON.stringify(doc({ wrapper: inherited }, 1)));
  const cycle = { name: "wrapper", severity: "high", via: ["wrapper"] };
  const unexplained = readNpmAuditReport(
    JSON.stringify(doc({ example: known, wrapper: cycle }, 2)),
  );
  for (const [report, count] of [
    [invalid, 1],
    [wrongCount, 1],
    [dangling, 1],
    [unexplained, 2],
  ] as const) {
    assert.equal(report.count, count);
    assert.equal(npmAuditGap(report, withExit(1), "info")?.status, "partial");
  }
});

function runBaseline(t: TestContext, value: unknown, exitCode: number) {
  const { project, env } = auditFixture(t);
  writeFileSync(
    join(project, "package-lock.json"),
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        "": {},
        "node_modules/example": { version: "1.0.0" },
        "node_modules/wrapper": { version: "1.0.0" },
      },
    }),
  );
  const code = `process.stdout.write(${JSON.stringify(JSON.stringify(value))}); process.exitCode = ${exitCode}`;
  return runAudit(
    project,
    { manager: "npm", command: [process.execPath, "-e", code] },
    180_000,
    env,
  );
}

it("does not treat a malformed success as an empty baseline audit", (t) => {
  const result = runBaseline(t, { message: "audit report missing" }, 0);
  assert.ok(result.error);
  assert.deepEqual(result.advisories, []);
});

it("keeps a readable baseline advisory when another record is incomplete", (t) => {
  const input = doc({ example: known, wrapper: {} }, 2);
  const result = runBaseline(t, input, 1);
  assert.ok(result.error);
  assert.deepEqual(result.advisories, [
    { id: "GHSA-2222-3333-4444", package: "example", severity: "high", title: "Example" },
  ]);
});

it("blocks a baseline update when the report includes findings without a baseline identifier", (t) => {
  const via = [{ ...advisory, url: "https://registry.npmjs.org/advisory/1" }];
  const result = runBaseline(t, doc({ example: { ...known, via } }, 1), 1);
  assert.match(result.error ?? "", /baseline GHSA identifier/);
  assert.deepEqual(result.advisories, []);
});

it("rejects a higher severity whose direct cause only supports a lower one", () => {
  const report = readNpmAuditReport(
    JSON.stringify(
      doc(
        {
          example: { ...known, via: [{ ...advisory, severity: "low" }] },
        },
        1,
      ),
    ),
  );
  assert.equal(report.count, 1);
  assert.equal(npmAuditGap(report, withExit(1), "high")?.status, "partial");
});
