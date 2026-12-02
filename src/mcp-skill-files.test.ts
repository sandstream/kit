import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { diffSkillManifests, skillManifests, unpinnableSkills } from "./mcp-skill-files.js";

const d = (c: string) => `sha256:${c.repeat(64)}`;
const skill = (files: [string, string, number][] | "dynamic") => ({
  uri: "skill://review/SKILL.md",
  frontmatter: { name: "review", description: "Review code." },
  resources:
    files === "dynamic"
      ? "dynamic"
      : files.map(([path, digest, size]) => ({ uri: `skill://review/${path}`, digest, size })),
});

describe("mcp skill file manifests", () => {
  it("pins each file by its path within the skill, digest and size", () => {
    const m = skillManifests([
      skill([
        ["SKILL.md", d("a"), 9],
        ["ref/c.md", d("b"), 3],
      ]),
    ]);
    assert.deepEqual(m, {
      "skill://review/SKILL.md": { "SKILL.md": `${d("a")} 9`, "ref/c.md": `${d("b")} 3` },
    });
  });

  it("names each added, removed and changed file, and added or removed skills", () => {
    const before = skillManifests([
      skill([
        ["SKILL.md", d("a"), 9],
        ["old.md", d("b"), 3],
      ]),
    ]);
    const now = skillManifests([
      skill([
        ["SKILL.md", d("c"), 12],
        ["new.md", d("e"), 4],
      ]),
    ]);
    const changes = diffSkillManifests(before, now).map((c) => `${c.file}:${c.change}`);
    assert.deepEqual(changes, ["SKILL.md:changed", "new.md:added", "old.md:removed"]);
    assert.deepEqual(
      diffSkillManifests({}, now).map((c) => c.change),
      ["skill added"],
    );
    assert.deepEqual(
      diffSkillManifests(now, {}).map((c) => c.change),
      ["skill removed"],
    );
    assert.deepEqual(diffSkillManifests(now, now), []);
  });

  it("reports a skill that turns dynamic, and names skills it cannot pin", () => {
    const pinned = skillManifests([skill([["SKILL.md", d("a"), 9]])]);
    const dyn = skillManifests([skill("dynamic")]);
    assert.deepEqual(
      diffSkillManifests(pinned, dyn).map((c) => c.change),
      ["now dynamic"],
    );
    assert.match(unpinnableSkills(dyn)[0].why, /dynamic/);
    const bad = skillManifests([skill([["SKILL.md", "md5:abc", 9]])]);
    assert.match(unpinnableSkills(bad)[0].why, /no valid sha256 digest for SKILL\.md/);
    assert.deepEqual(unpinnableSkills(pinned), []);
  });
});
