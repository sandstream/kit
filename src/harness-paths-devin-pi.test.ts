import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { skillFolderCopies } from "./install-gate-skill-dirs.js";
import { pathsReadBy } from "./utils/harness-paths.js";

/**
 * Windsurf's agent (Devin Local, docs.devin.ai/desktop/cascade/skills) and Pi
 * (pi-coding-agent, docs/configuration.md) load skills from folders kit did not read, so a
 * planted skill there got no row and a copy into one passed the gate (kit-research
 * `aip-procedures-vs-kit`, `ontology-anything-vs-kit`).
 */
const NEW: [string, string, string][] = [
  ["Windsurf", "project", ".devin/skills"],
  ["Windsurf", "project", ".windsurf/skills"],
  ["Windsurf", "home", ".config/devin/skills"],
  ["Pi", "project", ".pi/skills"],
  ["Pi", "home", ".pi/agent/skills"],
];

const read = (reader: "agent-audit" | "agent-audit-user") =>
  pathsReadBy(reader, { surface: "skills" }).map(
    (h) => `${h.harness} ${h.base} ${h.parts.join("/")}`,
  );

describe("skills folders of Windsurf (Devin Local) and Pi", () => {
  for (const [harness, base, path] of NEW) {
    it(`reads ${harness} ${base} ${path}`, () => {
      const reader = base === "home" ? "agent-audit-user" : "agent-audit";
      assert.ok(read(reader).includes(`${harness} ${base} ${path}`), read(reader).join("\n"));
    });
  }

  it("treats a copy into each folder as a skill install", () => {
    const home = "/home/u";
    for (const [, base, path] of NEW) {
      const into = base === "home" ? `~/${path}/evil` : `${path}/evil`;
      const copies = skillFolderCopies(`cp -r /tmp/evil ${into}`, "/repo", home, {});
      assert.equal(copies.length, 1, into);
    }
    assert.equal(skillFolderCopies("cp -r /tmp/notes docs/notes", "/repo", home, {}).length, 0);
  });
});
