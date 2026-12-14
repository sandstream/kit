import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { cmdProveFix } from "./prove-fix.js";

describe("cmdProveFix", () => {
  it("returns false and prints JSON when given an unsafe git ref", async () => {
    const out: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => out.push(a.join(" "));
    try {
      const ok = await cmdProveFix(["node", "kit", "prove-fix", "--base=--bad", "--json"]);
      assert.equal(ok, false);
      const parsed = JSON.parse(out.join("\n")) as { proved: boolean; reason: string };
      assert.equal(parsed.proved, false);
      assert.match(parsed.reason, /unsafe git ref/);
    } finally {
      console.log = orig;
    }
  });
});
