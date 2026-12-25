import { it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateRunnerInputs } from "./monkey-test-runner-inputs.js";
import type { RunContext } from "./monkey-test-runner-context.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

it("stops a run on bad project rules, and has no step for a project without rules", async () => {
  const root = mkdtempSync(join(tmpdir(), "kit-monkey-inputs-"));
  try {
    const plan = { requirements: { roles: { required: false } } };
    const context = () =>
      ({ root, env: {}, plan, findings: [], steps: [] }) as unknown as RunContext;
    const role = { id: "public", allowRoutes: ["/"], denyRoutes: [], requiredText: ["home"] };
    mkdirSync(join(root, ".kit", "monkey-test"), { recursive: true });
    const write = (name: string, value: unknown) =>
      writeFileSync(join(root, ".kit", "monkey-test", name), JSON.stringify(value));
    write("role-matrix.json", { configured: true, roles: [{ ...role, forbiddenText: [] }] });
    const without = context();
    assert.equal(await validateRunnerInputs(without), true);
    assert.deepEqual(without.steps, []);
    write("rules.json", { rules: [] });
    const bad = context();
    assert.equal(await validateRunnerInputs(bad), false);
    assert.equal(bad.steps[0]?.status, "fail");
    assert.equal(bad.findings[0]?.title, "Project rules invalid");
  } finally {
    rmTemp(root);
  }
});
