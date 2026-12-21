import { it } from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { scriptRefs } from "./install-gate-script-refs.js";

const dir = resolve("/work");
const refs = (text: string) =>
  scriptRefs([text], { dir, home: dir, vars: new Map(), self: null, zero: null });

it("names each use of a script, in order", () => {
  const found = refs("bash a.sh; . b.sh; ./c.sh; sh < d.sh; cat e.sh f.sh | bash -s");
  assert.deepEqual(
    found.map((r) => [r.use, r.word]),
    [
      ["shell", "a.sh"],
      ["source", "b.sh"],
      ["direct", "./c.sh"],
      ["stdin", "d.sh"],
      ["stdin", "e.sh"],
      ["stdin", "f.sh"],
    ],
  );
  assert.equal(found[0]!.path, resolve(dir, "a.sh"));
});

it("follows the directory in and out of a subshell", () => {
  const paths = refs("(cd sub && ./a.sh); ./b.sh").map((r) => r.path);
  assert.deepEqual(paths, [resolve(dir, "sub", "a.sh"), resolve(dir, "b.sh")]);
  assert.equal(refs("cd $X; ./a.sh")[0]!.path, null);
});
