import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

const ROOT = resolve(import.meta.dirname, "..");
type Case = { name: string; gate: string; expect: number; payload: Record<string, unknown> };
const mod = (await import(
  pathToFileURL(join(ROOT, "scripts", "verify-packed-gates.mjs")).href
)) as {
  CASES: Case[];
};

describe("verify-packed-gates", () => {
  it("covers both allow (0) and deny (2) exits across the slim gates", () => {
    assert.ok(mod.CASES.length >= 6);
    assert.ok(mod.CASES.some((c) => c.expect === 0));
    assert.ok(mod.CASES.some((c) => c.expect === 2));
    for (const gate of ["gate-bash", "gate-env", "gate-egress", "gate-fs", "gate-limits"]) {
      assert.ok(
        mod.CASES.some((c) => c.gate === gate),
        `missing case for ${gate}`,
      );
    }
  });

  it("uses unique case names and valid tool payloads", () => {
    const names = new Set(mod.CASES.map((c) => c.name));
    assert.equal(names.size, mod.CASES.length);
    for (const c of mod.CASES) {
      assert.equal(typeof c.payload.tool_name, "string");
      assert.ok(c.expect === 0 || c.expect === 2);
    }
  });
});
