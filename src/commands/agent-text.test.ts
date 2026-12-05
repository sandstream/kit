import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { rmTemp } from "../temp-cleanup.test-support.js";
import { cmdAgentText } from "./agent-text.js";

const BLOCK = "- Start: `kit check`, then fix what fails before anything else.\n";

async function run(
  t: { after: (fn: () => void) => void; mock: { method: typeof import("node:test").mock.method } },
  args: string[],
): Promise<{ ok: boolean; out: string }> {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-text-cmd-"));
  writeFileSync(join(dir, "CLAUDE.md"), `# Claude\n${BLOCK}`);
  writeFileSync(join(dir, "AGENTS.md"), `# Agents\n${BLOCK}`);
  const cwd = process.cwd();
  const argv = process.argv;
  process.chdir(dir);
  process.argv = ["node", "kit", "agent-text", ...args];
  t.after(() => {
    process.chdir(cwd);
    process.argv = argv;
    rmTemp(dir);
  });
  const lines: string[] = [];
  t.mock.method(console, "log", (...values: unknown[]) => lines.push(values.join(" ")));
  const ok = await cmdAgentText();
  return { ok, out: lines.join("\n") };
}

describe("kit agent-text", () => {
  it("prints JSON with --json", async (t) => {
    const { ok, out } = await run(t, ["--json"]);
    assert.equal(ok, true);
    const report = JSON.parse(out);
    assert.deepEqual(
      report.files.map((f: { path: string }) => f.path),
      ["AGENTS.md", "CLAUDE.md"],
    );
    assert.equal(report.totals.repeatedBytes, Buffer.byteLength(BLOCK));
  });

  it("prints files, harnesses and the repeated bytes for a person", async (t) => {
    const { ok, out } = await run(t, []);
    assert.equal(ok, true);
    assert.match(out, /CLAUDE\.md/);
    assert.match(out, /By harness/);
    assert.match(out, /Claude Code/);
    assert.match(out, /2 file\(s\), \d+ B; 64 B repeat a line already in another file/);
    assert.match(out, /Harnesses covered: .*Codex/);
  });
});
