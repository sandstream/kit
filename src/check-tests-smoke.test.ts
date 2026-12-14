import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkTests } from "./check-tests.js";
import { runCheckGate } from "./check-run.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

/** A tree with one tested source file, an optional `.kit.toml` and optional extra files. */
function project(t: { after: (fn: () => void) => void }, files: Record<string, string> = {}) {
  const root = mkdtempSync(join(tmpdir(), "kit-smoke-"));
  t.after(() => rmTemp(root));
  mkdirSync(join(root, "src"));
  writeFileSync(join(root, "src", "app.ts"), "export const app = 1;\n");
  writeFileSync(join(root, "src", "app.test.ts"), "// sibling\n");
  for (const [rel, text] of Object.entries(files)) {
    const parts = rel.split("/");
    mkdirSync(join(root, ...parts.slice(0, -1)), { recursive: true });
    writeFileSync(join(root, ...parts), text);
  }
  return root;
}

const smokeRow = async (cwd: string, enforceTests = false) => {
  const run = await runCheckGate({ cwd, categories: ["tests"], enforceTests });
  return run.tests.find((r) => r.name === "smoke test present");
};

// Measured on main: `requireSmoke` was set by no caller but a test, so `kit check` never showed the
// row whatever the project wanted, and a CHANGELOG entry said the check looks for an `@smoke` spec.
describe("[tests] require_smoke", () => {
  it("unset: no smoke row", async (t) => {
    assert.equal(await smokeRow(project(t, { ".kit.toml": "version = 1\n" })), undefined);
  });

  it("set: the row warns on a repo with no smoke spec, and fails under --enforce-tests", async (t) => {
    const root = project(t, { ".kit.toml": "[tests]\nrequire_smoke = true\n" });
    const row = await smokeRow(root);
    assert.equal(row?.status, "warn");
    assert.match(row?.detail ?? "", /no @smoke-tagged spec under e2e\/, tests\/e2e\/ or smoke\//);
    assert.equal((await smokeRow(root, true))?.status, "fail");
  });

  it("set: a Playwright spec tagged @smoke passes it", async (t) => {
    const root = project(t, {
      ".kit.toml": "[tests]\nrequire_smoke = true\n",
      "e2e/home.spec.ts": 'test("home loads @smoke", async () => {});\n',
    });
    assert.equal((await smokeRow(root))?.status, "pass");
  });
});

// Measured on main: the smoke search reused the coverage walk, which drops `.spec.ts` and
// `.test.ts`, so `e2e/home.spec.ts` tagged `@smoke` was never seen and the row could not pass.
describe("smoke search", () => {
  for (const file of ["e2e/home.spec.ts", "tests/e2e/flow.test.js", "smoke/check.spec.mjs"]) {
    it(`finds an @smoke tag in ${file}`, async (t) => {
      const root = project(t, { [file]: 'test("loads", { tag: "@smoke" }, async () => {});\n' });
      const rows = await checkTests({ cwd: root, requireSmoke: true });
      assert.equal(rows.find((r) => r.name === "smoke test present")?.status, "pass");
    });
  }

  it("a spec without the tag does not count", async (t) => {
    const root = project(t, { "e2e/home.spec.ts": 'test("home loads", async () => {});\n' });
    const rows = await checkTests({ cwd: root, requireSmoke: true });
    assert.equal(rows.find((r) => r.name === "smoke test present")?.status, "warn");
  });
});
