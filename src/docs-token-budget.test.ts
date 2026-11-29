import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const read = (path: string): string => readFileSync(resolve(root, path), "utf8");

/** Non-test sources under src that pass a token estimate into the budget ledger. */
function tokenProducers(): string[] {
  const out: string[] = [];
  const walk = (dir: string): void => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.ts$/.test(e.name) && !/\.test\.ts$|test-support\.ts$/.test(e.name)) {
        if (/estimatedTokens\s*:\s*[^n\s]/.test(readFileSync(p, "utf8"))) out.push(p);
      }
    }
  };
  walk(resolve(root, "src"));
  return out.filter((p) => !/(budget|governance-middleware)\.ts$/.test(p));
}

// kit-research artex-lab-review-vs-kit: a governed run left the status at "Tokens: 0/1,000",
// because nothing reports token counts to `max_tokens_per_day`. Until something does, every doc
// that shows the key says so, and points at `kit usage` for counts after the fact.
describe("max_tokens_per_day in the docs", () => {
  it("still has no producer, so the docs below must stay as they are", () => {
    assert.deepEqual(tokenProducers(), []);
  });

  for (const doc of ["README.md", "GOVERNANCE.md", "docs/INSPECTION_COMMANDS.md"]) {
    it(`${doc} says it counts nothing and names kit usage`, () => {
      const text = read(doc);
      assert.match(text, /max_tokens_per_day/);
      assert.match(text, /counts nothing|never blocks/);
      assert.match(text, /kit usage --tab memory/);
      assert.doesNotMatch(text, /Token \(daily\) and operation \(hourly\) tracking/);
    });
  }

  it("the defaults table lists it as counting nothing", () => {
    const text = read("docs/ENFORCEMENT_AND_AUDIT.md");
    assert.match(text, /\| `max_tokens_per_day` \| .*\*\*counts nothing\*\*/);
  });
});
