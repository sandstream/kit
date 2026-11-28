import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it, type TestContext } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkAllowScripts } from "./check-security.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function project(t: TestContext, manifest?: string | Uint8Array): string {
  const root = mkdtempSync(join(tmpdir(), "kit-grant-lines-"));
  t.after(() => rmTemp(root));
  if (manifest !== undefined) writeFileSync(join(root, "package.json"), manifest);
  return root;
}

async function grantRow(root: string) {
  return securityCheckToJson(await checkAllowScripts(root));
}

function location(line: number, pattern: string) {
  return { status: "located", locations: [{ file: "package.json", line, pattern }] };
}

it("distinguishes an absent manifest from readable evidence of no script grants", async (t) => {
  const cases = [
    { manifest: undefined, status: "skip", evidenceStatus: "missing" },
    {
      manifest: '{"dependencies":{"lib":"1.0.0"}}',
      status: "skip",
      evidenceStatus: "complete-empty",
    },
    { manifest: '{"allowScripts":{}}', status: "pass", evidenceStatus: "complete-empty" },
  ];
  for (const { manifest, status, evidenceStatus } of cases) {
    const row = await grantRow(project(t, manifest));
    assert.equal(row.status, status);
    assert.equal(row.evidenceStatus, evidenceStatus);
    assert.equal(row.findingSources, undefined);
  }
});

const invalidManifests = [
  { label: "a null manifest", manifest: "null" },
  { label: "an array manifest", manifest: "[]" },
  { label: "invalid JSON", manifest: '{"allowScripts":untrusted-fixture-text}' },
  { label: "a null grant field", manifest: '{"allowScripts":null}' },
  { label: "an array grant field", manifest: '{"allowScripts":["untrusted-fixture-text"]}' },
  {
    label: "invalid UTF-8",
    manifest: Buffer.concat([
      Buffer.from('{"allowScripts":{},"description":"untrusted-fixture-text'),
      Buffer.of(0xff),
      Buffer.from('"}'),
    ]),
  },
];

for (const { label, manifest } of invalidManifests) {
  it(`reports ${label} as malformed grant evidence`, async (t) => {
    const row = await grantRow(project(t, manifest));
    assert.equal(row.status, "warn");
    assert.equal(row.evidenceStatus, "malformed");
    assert.equal(row.didNotRun, true);
    assert.equal(row.scanIncomplete, true);
    assert.equal(row.findingSources, undefined);
    assert.doesNotMatch(row.detail, /untrusted-fixture-text/);
  });
}

it("reports a nonregular package.json as unavailable grant evidence", async (t) => {
  const root = project(t);
  mkdirSync(join(root, "package.json"));
  const row = await grantRow(root);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "unavailable");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.findingSources, undefined);
});

it("masks credential-shaped names in grant details while retaining the location", async (t) => {
  const token = "ghp_" + "q".repeat(36);
  const root = project(
    t,
    JSON.stringify(
      { dependencies: { [token]: "1.0.0" }, allowScripts: { [token]: true } },
      null,
      2,
    ),
  );
  const row = await grantRow(root);
  assert.equal(row.status, "warn");
  assert.ok(!row.detail.includes(token));
  assert.match(row.detail, /\[REDACTED\]/);
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [location(6, "npm-script-grant-unpinned")],
  );
});

it("reports a malformed version-shaped grant as unpinned", async (t) => {
  const row = await grantRow(
    project(t, '{"dependencies":{"lib":"1.0.0"},"allowScripts":{"lib@01.2.3":true}}'),
  );
  assert.equal(row.status, "warn");
  assert.match(row.detail, /unpinned grant/);
});

it("retains the source of a valid unpinned grant after a malformed sibling", async (t) => {
  const root = project(
    t,
    [
      "{",
      '  "dependencies": {"lib": "1.0.0"},',
      '  "allowScripts": {',
      '    "untrusted-fixture-text": 7,',
      '    "lib": true',
      "  }",
      "}",
    ].join("\n"),
  );
  const row = await grantRow(root);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.hasFindings, true);
  assert.match(row.detail, /unpinned grant/);
  assert.doesNotMatch(row.detail, /untrusted-fixture-text/);
  assert.deepEqual(
    row.findingSources?.map(({ evidence }) => evidence),
    [location(5, "npm-script-grant-unpinned")],
  );
});

it("keeps all four known grant findings when escaped duplicate keys make authority ambiguous", async (t) => {
  const root = project(
    t,
    [
      "{",
      '  "example": {"allowScripts": {"old": true}},',
      '  "dependencies": {"lib": "1.0.0", "other": "1.0.0"},',
      '  "allowScripts": {"discarded": true},',
      '  "\\u0061llowScripts": {',
      '    "lib": false,',
      '    "\\u006cib": true,',
      '    "old": true,',
      '    "other@1.0.0": true,',
      '    "blocked": false',
      "  }",
      "}",
    ].join("\r\n"),
  );
  writeFileSync(
    join(root, ".kit-triage.jsonl"),
    '{"type":"npm","target":"other","timestamp":"2000-01-01T00:00:00Z"}\n',
  );
  const result = await grantRow(root);
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "high");
  assert.equal(result.evidenceStatus, "partial");
  assert.equal(result.didNotRun, true);
  assert.equal(result.scanIncomplete, true);
  assert.equal(result.hasFindings, true);
  assert.match(result.detail, /never triaged.*triage is older.*unpinned grant.*stale grant/);
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence),
    [
      location(7, "npm-script-grant-untriaged"),
      location(9, "npm-script-grant-stale-triage"),
      location(7, "npm-script-grant-unpinned"),
      location(8, "npm-script-grant-stale"),
    ],
  );
});

it("does not clear a grant check when duplicate keys leave no effective grant", async (t) => {
  const root = project(t, '{"allowScripts":{"lib":true,"\\u006cib":false}}');
  const row = await grantRow(root);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.didNotRun, true);
  assert.equal(row.scanIncomplete, true);
  assert.equal(row.findingSources, undefined);
});

it("passes a valid exact grant with a matching fresh triage record", async (t) => {
  const root = project(t, '{"dependencies":{"lib":"1.0.0"},"allowScripts":{"lib@1.0.0":true}}');
  writeFileSync(
    join(root, ".kit-triage.jsonl"),
    JSON.stringify({ type: "npm", target: "lib@1.0.0", timestamp: new Date().toISOString() }) +
      "\n",
  );
  const row = await grantRow(root);
  assert.equal(row.status, "pass");
  assert.equal(row.evidenceStatus, "complete-empty");
  assert.match(row.detail, /1 grant\(s\), every one pinned to an exact version/);
  assert.equal(row.scanIncomplete, undefined);
  assert.equal(row.findingSources, undefined);
});
