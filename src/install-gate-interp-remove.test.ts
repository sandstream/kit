import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { interpreterRemovals, removedPaths } from "./install-gate-interp-remove.js";

describe("install gate interp-remove: literal paths", () => {
  it("reads each language's recursive delete, literals only", () => {
    assert.deepEqual(
      removedPaths("import shutil; shutil.rmtree('a'); shutil.rmtree(p)", "python"),
      ["a"],
    );
    assert.deepEqual(removedPaths("fs.rmSync('a',{recursive:true}); fs.rmSync('b')", "node"), [
      "a",
    ]);
    assert.deepEqual(removedPaths('rmtree("a", "b"); remove_tree("$x")', "perl"), ["a", "b"]);
    assert.deepEqual(removedPaths('FileUtils.rm_r("a"); FileUtils.rm_rf("#{x}")', "ruby"), ["a"]);
  });

  it("hands each path on as one quoted rm -r word", () => {
    assert.deepEqual(
      interpreterRemovals(`python3 -c "import shutil; shutil.rmtree(\\"it's; x\\")"`),
      ["rm -r -- 'it'\\''s; x'"],
    );
  });
});

describe("install gate interp-remove: limits", () => {
  it("reads nothing from a language it does not know or from empty code", () => {
    assert.deepEqual(removedPaths("", "python"), []);
    assert.deepEqual(interpreterRemovals("echo shutil.rmtree"), []);
  });
});
