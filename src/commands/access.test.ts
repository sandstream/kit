import { it } from "node:test";
import assert from "node:assert/strict";
import { renderAccess } from "./access.js";

it("groups by kind, people first, and strips control characters", () => {
  const entry = { has: "admin on the repository", source: "GitHub" };
  const text = renderAccess({
    schema: "kit-access/1",
    at: "2026-01-02T03:04:05.000Z",
    entries: [
      { kind: "workflow", who: "ci.yml / ship", has: "secrets X", source: "ci.yml" },
      { kind: "person", who: "octo\u001b[2J", ...entry },
    ],
    notRead: ["cloud"],
  });
  assert.ok(text.indexOf("People") < text.indexOf("Workflow jobs"));
  assert.ok(!text.includes("\u001b[2J"));
  assert.match(text, /- cloud$/);
});
