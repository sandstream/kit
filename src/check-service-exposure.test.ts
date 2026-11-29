import assert from "node:assert/strict";
import { it } from "node:test";
import { parseListenerTable } from "./check-ai-devservers.js";
import { checkFindingEvidence } from "./check-finding-evidence.js";
import { checkServiceExposure, gateStatus } from "./check-security.js";

function exposureRows(...lines: string[]) {
  return checkServiceExposure(parseListenerTable(lines.join("\n"))).map(checkFindingEvidence);
}

it("reports one source per exposed default service port across wildcard address families", () => {
  const rows = exposureRows(
    "LISTEN 0 1024 0.0.0.0:11434 0.0.0.0:*",
    "LISTEN 0 1024 :::11434 :::*",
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

it("identifies specific non-loopback addresses without copying unrelated socket output", () => {
  const [ollama, api] = exposureRows(
    "LISTEN 0 1024 192.0.2.33:11434 0.0.0.0:*",
    'LISTEN 0 1024 [2001:db8::12]:3199 [::]:* users:(("unrelated-fixture-data"))',
  );
  for (const [row, rule] of [
    [ollama, "ollama"],
    [api, "remote-api"],
  ] as const) {
    assert.equal(row.status, "warn");
    assert.equal(row.hasFindings, true);
    assert.deepEqual(row.findingSources, [
      {
        severity: "medium",
        evidence: { status: "missing", reported: [{ pattern: `${rule}-non-loopback-listener` }] },
      },
    ]);
  }
  assert.doesNotMatch(
    JSON.stringify([ollama, api]),
    /192\.0\.2\.33|2001:db8|unrelated-fixture-data/,
  );
});

it("warns for both default ports when non-loopback and loopback listeners coexist in either order", () => {
  const lines = [
    "LISTEN 0 128 127.0.0.1:11434 0.0.0.0:*",
    "LISTEN 0 128 192.0.2.33:11434 0.0.0.0:*",
    "LISTEN 0 128 127.0.0.1:3199 0.0.0.0:*",
    "LISTEN 0 128 192.0.2.33:3199 0.0.0.0:*",
  ];
  for (const table of [lines, [...lines].reverse()]) {
    const rows = exposureRows(...table);
    assert.deepEqual(
      rows.map(({ status }) => status),
      ["warn", "warn"],
    );
    assert.deepEqual(
      rows.map(({ findingSources }) => findingSources?.length),
      [1, 1],
    );
  }
});

it("classifies macOS and Windows local IPv4 and IPv6 endpoints", () => {
  const mac = exposureRows(
    "tcp4 0 0 127.0.0.1.11434 *.* LISTEN",
    "tcp6 0 0 fe80::1%en0.11434 *.* LISTEN",
    "tcp6 0 0 0:0:0:0:0:0:0:0.3199 *.* LISTEN",
  );
  assert.deepEqual(
    mac.map(({ status }) => status),
    ["warn", "warn"],
  );
  assert.match(mac[0].detail, /non-loopback address/);
  assert.match(mac[1].detail, /all interfaces/);

  const windows = exposureRows(
    "TCP [::ffff:7f00:1]:11434 [::]:0 LISTENING",
    "TCP [0:0:0:0:0:0:0:1]:3199 [::]:0 LISTENING",
    "TCP 127.12.1.0:3199 0.0.0.0:0 LISTENING",
  );
  for (const row of windows) {
    assert.equal(row.status, "pass");
    assert.equal(row.detail, "localhost only");
    assert.equal(row.findingSources, undefined);
  }
});

it("distinguishes unavailable tables and target ports without a verified local listener", () => {
  const rows = checkServiceExposure(null);
  assert.deepEqual(
    rows.map(({ evidenceStatus }) => evidenceStatus),
    ["unavailable", "unavailable"],
  );

  const missing = exposureRows(
    "truncated listener output",
    "LISTEN 0 10 127.0.0.1:12434 127.0.0.1:11434",
    "LISTEN 0 10 127.0.0.1:3000 127.0.0.1:3199",
    "LISTEN 0 10 999.0.0.1:3199 0.0.0.0:*",
  );
  assert.deepEqual(
    missing.map(({ evidenceStatus }) => evidenceStatus),
    ["missing", "missing"],
  );
  for (const row of [...rows, ...missing]) {
    assert.equal(row.status, "skip");
    assert.equal(row.hasFindings, undefined);
    assert.equal(row.findingSources, undefined);
  }
});
