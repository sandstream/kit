import assert from "node:assert/strict";
import { it } from "node:test";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { checkServiceExposure, gateStatus } from "./check-security.js";

async function exposureRows(...output: (string | Error)[]) {
  let calls = 0;
  const rows = await checkServiceExposure(async () => {
    const next = output[calls++];
    if (typeof next !== "string") throw next;
    return { stdout: next };
  });
  assert.equal(calls, output.length);
  return rows.map(checkFindingEvidence);
}

it("reports one source per exposed default service port using the existing listener output", async () => {
  const rows = await exposureRows(
    "NAME ID SIZE",
    "LISTEN 0 1024 0.0.0.0:11434 0.0.0.0:*\nLISTEN 0 1024 :::11434 :::*",
    "tcp6 0 0 :::3199 :::* LISTEN 500/fixture",
  );
  assert.deepEqual(
    rows.map(({ name }) => name),
    ["Ollama", "Remote API"],
  );
  for (const [index, pattern] of [
    "ollama-wildcard-listener",
    "remote-api-wildcard-listener",
  ].entries()) {
    const row = rows[index];
    assert.equal(row.status, "warn");
    assert.equal(gateStatus(row), "warn");
    assert.equal(row.severity, "medium");
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      { severity: "medium", evidence: { status: "missing", reported: [{ pattern }] } },
    ]);
  }
});

it("identifies a verified non-loopback listener without copying unrelated socket output", async () => {
  const [ollama, api] = await exposureRows(
    "not running",
    'LISTEN 0 1024 [2001:db8::12]:3199 [::]:* users:(("unrelated-fixture-data"))',
  );
  assert.equal(ollama.status, "skip");
  assert.equal(ollama.findingSources, undefined);
  assert.equal(api.status, "warn");
  assert.equal(api.hasFindings, true);
  assert.deepEqual(api.findingSources, [
    {
      severity: "medium",
      evidence: { status: "missing", reported: [{ pattern: "remote-api-non-loopback-listener" }] },
    },
  ]);
  assert.doesNotMatch(JSON.stringify(api), /2001:db8|unrelated-fixture-data/);
});

it("keeps skip, localhost pass and unverified warning verdicts without findings", async () => {
  for (const [ollamaOutput, ollamaListener, apiListener, expected] of [
    ["not running", undefined, "no listener", ["skip", "skip"]],
    [
      "NAME ID SIZE",
      "LISTEN 0 10 127.0.0.1:11434 0.0.0.0:*",
      "LISTEN 0 10 [::1]:3199 [::]:*",
      ["pass", "pass"],
    ],
    ["NAME ID SIZE", new Error("probe failed"), "truncated listener output", ["skip", "warn"]],
    [new Error("tool missing"), undefined, new Error("probe failed"), ["skip", "skip"]],
    [
      "NAME ID SIZE",
      "LISTEN 0 10 127.0.0.1:12434 0.0.0.0:11434",
      "LISTEN 0 10 127.0.0.1:3000 0.0.0.0:3199",
      ["warn", "warn"],
    ],
  ] as const) {
    const rows = await exposureRows(
      ollamaOutput,
      ...(ollamaListener === undefined ? [] : [ollamaListener]),
      apiListener,
    );
    assert.deepEqual(
      rows.map(({ status }) => status),
      expected,
    );
    for (const row of rows) {
      assert.equal(row.hasFindings, undefined);
      assert.equal(row.findingSources, undefined);
    }
  }
});
