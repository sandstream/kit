import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mergeSources, skillsCommand, skillSource, sourceLabel } from "./skill-sources.js";

const read = (line: string) => skillsCommand(line.split(" "));

describe("skillsCommand", () => {
  it("reads the sources and the picked skills of an add", () => {
    assert.deepEqual(read("add owner/repo")?.sources, [{ repo: "owner/repo" }]);
    for (const line of [
      "add owner/repo --skill one two -y",
      "add owner/repo -gs one two",
      "a --skill=one --skill=two owner/repo",
    ])
      assert.deepEqual(read(line)?.sources, [{ repo: "owner/repo", names: ["one", "two"] }], line);
    assert.deepEqual(read("use https://github.com/owner/repo/tree/v1/skills/x%20y")?.sources, [
      { repo: "owner/repo", ref: "v1", path: "skills/x y" },
    ]);
  });

  it("reads an update, its names and its scope", () => {
    const update = read("update one two -g --source owner/repo");
    assert.equal(update?.kind, "update");
    assert.deepEqual(update?.names, ["one", "two"]);
    assert.deepEqual([update?.global, update?.project], [true, false]);
    assert.equal(read("upgrade --discover -yp")?.discover, true);
    assert.equal(read("upgrade --discover -yp")?.project, true);
  });

  it("reads an install without a source as a restore", () => {
    for (const line of ["install", "i -y", "experimental_install"])
      assert.equal(read(line)?.kind, "restore", line);
  });

  it("leaves commands that fetch nothing", () => {
    for (const line of ["check", "list", "remove one", "find owner/repo", "init", "sync", ""])
      assert.equal(read(line), null, line);
  });
});

describe("skill sources", () => {
  it("joins the names of one repository, and takes all when one source names none", () => {
    const one = { repo: "o/r", names: ["a"] };
    assert.deepEqual(mergeSources([one, { repo: "O/R", names: ["b"] }]), [
      { repo: "o/r", names: ["a", "b"] },
    ]);
    assert.deepEqual(mergeSources([one, { repo: "o/r" }]), [{ repo: "o/r" }]);
    assert.equal(mergeSources([one, { repo: "o/r", ref: "v1" }]).length, 2);
  });

  it("names a source, and refuses one that is not on GitHub", () => {
    assert.equal(sourceLabel({ repo: "o/r", ref: "v1", path: "skills/x" }), "o/r#v1 (skills/x)");
    assert.equal(skillSource("https://other.example/o/r"), null);
  });
});
