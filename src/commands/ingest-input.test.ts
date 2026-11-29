import assert from "node:assert/strict";
import { symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { it } from "node:test";
import { DEPLOYMENT_REPORT_MAX_BYTES } from "../adapters/deployment-evidence.js";
import { createCliContractFixture } from "../cli-contract.test-support.js";

const sarif = JSON.stringify({ runs: [{ tool: { driver: { name: "fixture" } }, results: [] }] });
const reports = [
  ["sarif", sarif],
  ["osv", '{"results":[]}'],
  ["cloudflare-audit", "[]"],
] as const;

it("accepts an otherwise valid report at the exact byte limit", (t) => {
  const fixture = createCliContractFixture();
  t.after(() => fixture.cleanup());
  const bytes = Buffer.alloc(DEPLOYMENT_REPORT_MAX_BYTES, " ");
  bytes.write(sarif);
  writeFileSync(join(fixture.cwd, "report.json"), bytes);
  const result = fixture.run(["ingest", "sarif", "report.json", "--json"]);
  assert.equal(result.status, 0, result.stderr);
  assert.deepEqual(JSON.parse(result.stdout), {
    count: 0,
    findings: [],
    deploymentEvidence: { status: "unverified", reason: "no-independent-binding" },
  });
});

for (const [format, json] of reports) {
  it(`reports a one-byte-oversized ${format} file before interpreting its content`, (t) => {
    const fixture = createCliContractFixture();
    t.after(() => fixture.cleanup());
    const bytes = Buffer.alloc(DEPLOYMENT_REPORT_MAX_BYTES + 1, " ");
    bytes.write(json);
    writeFileSync(join(fixture.cwd, "private-fixture-name.json"), bytes);
    const result = fixture.run(["ingest", format, "private-fixture-name.json", "--json"]);
    assert.equal(result.status, 1, result.stderr);
    const output = JSON.parse(result.stdout);
    assert.equal(output.ok, false);
    assert.equal(output.reportGap, "unsupported");
    assert.match(output.error, /16 MiB/);
    assert.doesNotMatch(result.stdout + result.stderr, /private-fixture-name/);
  });
}

it("distinguishes malformed UTF-8 from JSON syntax without showing report bytes", (t) => {
  const fixture = createCliContractFixture();
  t.after(() => fixture.cleanup());
  const prefix = Buffer.from('{"runs":[{"tool":{"driver":{"name":"private-fixture-label');
  const suffix = Buffer.from('"}},"results":[]}]}');
  writeFileSync(
    join(fixture.cwd, "report.json"),
    Buffer.concat([prefix, Buffer.from([0xff]), suffix]),
  );
  const malformed = fixture.run(["ingest", "sarif", "report.json", "--json"]);
  assert.equal(malformed.status, 1, malformed.stderr);
  assert.equal(JSON.parse(malformed.stdout).reportGap, "malformed");
  assert.match(malformed.stderr, /not valid UTF-8/);
  assert.doesNotMatch(malformed.stdout + malformed.stderr, /private-fixture-label/);

  writeFileSync(join(fixture.cwd, "report.json"), "\uFEFF" + sarif);
  const bom = fixture.run(["ingest", "sarif", "report.json", "--json"]);
  assert.equal(bom.status, 1, bom.stderr);
  assert.equal(JSON.parse(bom.stdout).reportGap, "malformed");
  assert.match(bom.stderr, /not valid JSON/);
});

it("follows an ordinary explicit report link and refuses a pinned final link", (t) => {
  const fixture = createCliContractFixture();
  t.after(() => fixture.cleanup());
  writeFileSync(join(fixture.cwd, "report.json"), sarif);
  try {
    symlinkSync("report.json", join(fixture.cwd, "linked.json"), "file");
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (process.platform !== "win32" || (code !== "EPERM" && code !== "EACCES")) throw error;
    t.skip("Windows file symlinks require permission.");
    return;
  }
  const direct = fixture.run(["ingest", "sarif", "report.json", "--json"]);
  const linked = fixture.run(["ingest", "sarif", "linked.json", "--json"]);
  assert.equal(direct.status, 0, direct.stderr);
  assert.equal(linked.status, 0, linked.stderr);
  assert.deepEqual(JSON.parse(linked.stdout), JSON.parse(direct.stdout));

  const pinned = fixture.run([
    "ingest",
    "sarif",
    "linked.json",
    "--deployment-receipt",
    "receipt.json",
    "--deployment-receipt-sha256",
    "a".repeat(64),
    "--json",
  ]);
  assert.equal(pinned.status, 1, pinned.stderr);
  assert.equal(JSON.parse(pinned.stdout).reportGap, "unavailable");
});
