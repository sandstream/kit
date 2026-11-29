import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { auditAllowScripts, checkAllowScripts } from "./check-allow-scripts.js";

it("keeps supported npm grant entries around malformed peers", () => {
  const audit = auditAllowScripts(
    {
      "untrusted marker\n": true,
      "bad-shape": 7,
      "safe@1.0.0": true,
      "@scope/lib@1 || 2": "^1",
      blocked: false,
    },
    new Set(["safe", "@scope/lib", "blocked"]),
  );
  assert.deepEqual(audit.pinned, ["safe@1.0.0"]);
  assert.deepEqual(audit.unpinned, ["@scope/lib@1 || 2"]);
  assert.deepEqual(audit.denied, ["blocked"]);
  assert.match(audit.shapeError ?? "", /unsupported entry/);
  assert.doesNotMatch(audit.shapeError ?? "", /untrusted marker|bad-shape/);
});

it("retains a positioned unpinned grant without inferring staleness from incomplete declarations", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-allow-scripts-input-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(
    join(root, "package.json"),
    '{\n"dependencies":["an unsupported map"],\n"allowScripts":{\n"lib":true\n}\n}',
  );
  const row = await checkAllowScripts(root);
  assert.equal(row.status, "warn");
  assert.equal(row.evidenceStatus, "partial");
  assert.equal(row.hasFindings, true);
  assert.equal(row.didNotRun, true);
  assert.match(row.detail, /unpinned grant.*dependency declarations are incomplete/);
  assert.doesNotMatch(row.detail, /stale grant|unsupported map/);
  assert.deepEqual(row.findingSources, [
    {
      evidence: {
        status: "located",
        locations: [{ file: "package.json", line: 4, pattern: "npm-script-grant-unpinned" }],
      },
    },
  ]);
});
