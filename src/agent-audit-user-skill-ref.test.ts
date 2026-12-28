import { it } from "node:test";
import assert from "node:assert/strict";
import { surfaceRows } from "./agent-audit-user.js";

it("user skill references/: generic keyed-secret warns instead of failing critically", () => {
  const rows = surfaceRows(
    "~/.claude/skills/demo/references/example.md",
    "user skill",
    'api_key = "example-placeholder-value-123456"\n',
  );
  const row = rows.find((r) => r.name.includes("example.md"));
  assert.ok(row, "expected secret row for references/example.md");
  assert.equal(row.status, "warn");
  assert.equal(row.severity, "medium");
});

it("user skill references/: known vendor token format still fails critically", () => {
  const token = "sk_live_" + "51N9xPq7R2mK8vT4wZ6bY3cL1jF0hD9sG5eA2uI7oM4n";
  const rows = surfaceRows(
    "~/.claude/skills/demo/references/leak.md",
    "user skill",
    `STRIPE_KEY=${token}\n`,
  );
  const row = rows.find((r) => r.name.includes("leak.md"));
  assert.ok(row, "expected secret row for references/leak.md");
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "critical");
});

it("user skill SKILL.md: generic keyed-secret stays critical fail", () => {
  const rows = surfaceRows(
    "~/.claude/skills/demo/SKILL.md",
    "user skill",
    'api_key = "example-placeholder-value-123456"\n',
  );
  const row = rows.find((r) => r.name.includes("SKILL.md"));
  assert.ok(row, "expected secret row for SKILL.md");
  assert.equal(row.status, "fail");
  assert.equal(row.severity, "critical");
});
