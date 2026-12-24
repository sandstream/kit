import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkAgentConfig } from "./check-agent-config.js";
import { checkInstructionInvisible } from "./check-instruction-invisible.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("instruction-file invisible characters row", () => {
  it("warns in kit check, naming the line; passes clean files; skips without any", async (t) => {
    const root = mkdtempSync(join(tmpdir(), "kit-invisible-row-"));
    t.after(() => rmTemp(root));
    assert.equal(checkInstructionInvisible(root).status, "skip");
    writeFileSync(join(root, "AGENTS.md"), "# Rules\nBe kind.\n");
    assert.equal(checkInstructionInvisible(root).status, "pass");
    writeFileSync(join(root, "AGENTS.md"), "# Rules\nBe\u200B kind.\n");
    const rows = await checkAgentConfig(root, root, {});
    const row = rows.find((r) => r.name === "instruction-file invisible characters");
    assert.equal(row?.status, "warn");
    assert.deepEqual(row?.files, ["AGENTS.md:2 U+200B"]);
  });
});
