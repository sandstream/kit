import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { securityCheckToJson } from "./check-run.js";
import { checkAllowScripts } from "./check-security.js";

it("ties each active grant issue to its manifest key and keeps the original verdict", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-grant-lines-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  writeFileSync(
    join(root, "package.json"),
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
  const result = securityCheckToJson(await checkAllowScripts(root));
  assert.equal(result.status, "warn");
  assert.equal(result.severity, "high");
  assert.equal(result.scanIncomplete, undefined);
  assert.match(result.detail, /never triaged.*triage is older.*unpinned grant.*stale grant/);
  assert.deepEqual(
    result.findingSources?.map(({ evidence }) => evidence),
    [
      [7, "npm-script-grant-untriaged"],
      [9, "npm-script-grant-stale-triage"],
      [7, "npm-script-grant-unpinned"],
      [8, "npm-script-grant-stale"],
    ].map(([line, pattern]) => ({
      status: "located",
      locations: [{ file: "package.json", line, pattern }],
    })),
  );
});
