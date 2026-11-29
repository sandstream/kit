import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { it } from "node:test";
import { gateLiveness } from "./agent-config.js";
import { checkEnforcementEvidence } from "./check-enforcement-evidence.js";
import { SKIPPED_COMMITS_LOG } from "./hooks.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("reports an installed hook replaced by true as unverified and preserves bypass evidence", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "kit-hook-replaced-"));
  t.after(() => rmTemp(root));
  const directory = join(root, ".claude");
  mkdirSync(directory);
  const now = Date.UTC(2026, 10, 28);
  const timestamp = new Date(now).toISOString();
  writeFileSync(join(directory, ".kit-gates-installed"), timestamp + "\n");
  const hooks = ["true", `"${process.execPath}" gate-env`].map((command) => ({
    type: "command",
    command,
  }));
  writeFileSync(
    join(directory, "settings.json"),
    JSON.stringify({ hooks: { PreToolUse: [{ matcher: "Bash", hooks }] } }),
  );
  const live = gateLiveness(root);
  assert.equal(live.everInstalled, true);
  assert.equal(live.installGate, false);
  assert.equal(live.envGate, true);
  let proved = false;
  const row = await checkEnforcementEvidence(root, {
    now: () => now,
    liveness: gateLiveness,
    canRun: () => true,
    skipped: async () => ({
      entries: [{ timestamp, sha: "abcdef12", reason: "sentinel-missing", sourceLine: 2 }],
    }),
    prove: () => {
      proved = true;
      throw new Error("A missing gate cannot run its controls");
    },
  });
  assert.equal(proved, false);
  assert.equal(row.status, "warn");
  assert.equal(row.didNotRun, true);
  assert.equal(row.severity, "medium");
  assert.match(row.detail, /unverified: expected install or env-write gate wiring/);
  assert.match(row.detail, /1 commit\(s\) skipped the hook/);
  assert.deepEqual(row.findingSources?.[0]?.evidence, {
    status: "located",
    locations: [{ file: SKIPPED_COMMITS_LOG, pattern: "skipped-commit", line: 2 }],
  });
});
