import { it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { recordGatePassed } from "./gate-passed-record.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("records a push and a host once, and nothing for a call that stays on the machine", async () => {
  const [before, dir] = [process.cwd(), mkdtempSync(join(tmpdir(), "kit-gate-passed-"))];
  process.chdir(dir);
  try {
    const log = join(dir, ".kit-audit.jsonl");
    assert.equal(await recordGatePassed("gate-bash", {}, { commands: ["ls", "git status"] }), true);
    assert.equal(existsSync(log), false);
    const hosts = ["a.example", "a.example"];
    await recordGatePassed(
      "gate-x",
      { session_id: "s" },
      { commands: ["git push origin t"], hosts },
    );
    const { metadata, success } = JSON.parse(readFileSync(log, "utf8"));
    assert.deepEqual(
      [success, metadata.pushes, metadata.hosts],
      [true, ["origin t"], ["a.example"]],
    );
    assert.equal(metadata.session_id, "s");
  } finally {
    process.chdir(before);
    rmTemp(dir);
  }
});
