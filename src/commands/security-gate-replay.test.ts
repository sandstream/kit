import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { cmdSecurityGateReplay } from "./security-gate-replay.js";

function captureOutput(
  fn: () => Promise<boolean>,
): Promise<{ ok: boolean; out: string; err: string }> {
  const out: string[] = [];
  const err: string[] = [];
  const origLog = console.log;
  const origErr = console.error;
  console.log = (...a: unknown[]) => out.push(a.join(" "));
  console.error = (...a: unknown[]) => err.push(a.join(" "));
  return fn()
    .then((ok) => ({ ok, out: out.join("\n"), err: err.join("\n") }))
    .finally(() => {
      console.log = origLog;
      console.error = origErr;
    });
}

describe("cmdSecurityGateReplay", () => {
  it("replays a JSONL file and prints JSON shadow diff", async () => {
    const dir = mkdtempSync(join(tmpdir(), "kit-replay-cli-"));
    try {
      const file = join(dir, "audit.jsonl");
      writeFileSync(
        file,
        `${JSON.stringify({ command: "git status" })}\n${JSON.stringify({ command: "npm run deploy:staging" })}\n`,
      );
      const res = await captureOutput(() =>
        cmdSecurityGateReplay([
          "node",
          "kit",
          "security",
          "gate-replay",
          file,
          "--candidate-deny=npm run deploy",
          "--json",
        ]),
      );
      assert.equal(res.ok, true);
      const parsed = JSON.parse(res.out) as { total: number; newlyBlocked: unknown[] };
      assert.equal(parsed.total, 2);
      assert.equal(parsed.newlyBlocked.length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects missing file argument or empty candidate deny pattern", async () => {
    const missing = await captureOutput(() =>
      cmdSecurityGateReplay(["node", "kit", "security", "gate-replay"]),
    );
    assert.equal(missing.ok, false);
    assert.match(missing.err, /Usage:/);

    const badPattern = await captureOutput(() =>
      cmdSecurityGateReplay([
        "node",
        "kit",
        "security",
        "gate-replay",
        "does-not-matter.jsonl",
        "--candidate-deny=   ",
      ]),
    );
    assert.equal(badPattern.ok, false);
    assert.match(badPattern.err, /Invalid --candidate-deny/);
  });
});
