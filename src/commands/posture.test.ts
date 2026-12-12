/** `kit posture` text output: each item with its state, source, file and values. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { renderPosture } from "./posture.js";
import { c } from "../utils/colors.js";

describe("kit posture text", () => {
  it("marks each item in force or not, with its source, file, values and reason", () => {
    const text = renderPosture({
      schema: "kit-posture/1",
      sources: { kit_toml: "present", profile: "unsigned", protected_paths: "absent" },
      items: [
        {
          id: "profile.scope.egress",
          forbids: "The agent reaches no host outside this list.",
          source: "profile.scope",
          file: ".kit-profile.toml",
          key: "scope.egress",
          in_force: false,
          reason: "signature unsigned",
          values: ["registry.npmjs.org"],
        },
      ],
    });
    assert.match(text, /signed profile: unsigned/);
    assert.match(text, /not in force.*The agent reaches no host outside this list\./);
    assert.match(text, /profile\.scope · \.kit-profile\.toml · scope\.egress/);
    // The values line, whole: one exact line, not a host pattern that could match anywhere.
    assert.ok(text.split("\n").includes(`    ${c.dim}registry.npmjs.org${c.reset}`), text);
    assert.match(text, /signature unsigned/);
  });

  it("says so when nothing is forbidden", () => {
    const text = renderPosture({
      schema: "kit-posture/1",
      sources: { kit_toml: "absent", profile: "absent", protected_paths: "absent" },
      items: [],
    });
    assert.match(text, /Nothing is forbidden by kit/);
  });
});
