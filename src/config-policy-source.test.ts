import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { checkPolicyAgentWrites } from "./check-policy-ops.js";
import { policyFindingEvidence } from "./config-policy-source.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const FILE = ".kit.toml";
const PATTERN = "policy-agent-write-unknown-op";

function fixture(t: TestContext, lines: string[]) {
  const root = mkdtempSync(join(tmpdir(), "kit-policy-source-"));
  t.after(() => rmTemp(root));
  writeFileSync(join(root, FILE), lines.join("\r\n") + "\r\n");
  return root;
}

function located(line: number) {
  return {
    severity: "medium",
    evidence: { status: "located", locations: [{ file: FILE, line, pattern: PATTERN }] },
  };
}

it("reports each unknown array value at its own physical CRLF line", async (t) => {
  const root = fixture(t, [
    "version = 1",
    '# A comment with "env-set" cannot supply evidence.',
    '[policy."agent_writes"]',
    "'vercel' = [",
    String.raw`  "env-\u0073et",`,
    '  "env_set",',
    "  'env-set',",
    "]",
  ]);
  const row = await checkPolicyAgentWrites(root);
  assert.equal(row.status, "warn");
  assert.equal(row.severity, "medium");
  assert.equal(row.hasFindings, true);
  assert.equal(row.expectedLocatedFindingCount, 2);
  assert.equal(row.expectedReportedFindingCount, 0);
  assert.deepEqual(row.findingSources, [located(5), located(7)]);
  assert.equal(checkFindingEvidence(row).scanIncomplete, undefined);
});

it("binds quoted dotted keys and inline tables to the parsed policy section", async (t) => {
  const dotted = fixture(t, [
    "version = 1",
    'notes = """',
    'policy.agent_writes."fixture.vendor" = ["fixture-op"]',
    '"""',
    'policy.agent_writes."fixture.vendor" = ["fixture-op"]',
  ]);
  const inline = fixture(t, [
    "version = 1",
    'policy = { agent_writes = { "vercel" = ["vercel"] } }',
  ]);
  assert.deepEqual((await checkPolicyAgentWrites(dotted)).findingSources, [located(5)]);
  assert.deepEqual((await checkPolicyAgentWrites(inline)).findingSources, [located(2)]);
});

it("keeps only reported labels when edited bytes no longer match the validated array", () => {
  const evidence = policyFindingEvidence(
    { vercel: ["env-set", "env_unset"] },
    [{ vendor: "vercel", op: "env-set" }],
    '[policy.agent_writes]\nvercel = ["env_set", "env-set"]\n',
  );
  assert.deepEqual(evidence, {
    hasFindings: true,
    expectedLocatedFindingCount: 0,
    expectedReportedFindingCount: 1,
    findingSources: [
      {
        severity: "medium",
        evidence: { status: "missing", reported: [{ file: FILE, pattern: PATTERN }] },
      },
    ],
  });
});
