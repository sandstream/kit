import { it } from "node:test";
import assert from "node:assert/strict";
import { resolve } from "node:path";
import { scriptRefs } from "./install-gate-script-refs.js";

const dir = resolve("/work");
const refs = (text: string) =>
  scriptRefs([text], { dir, home: dir, vars: new Map(), self: null, zero: "/work/m.sh" });

it("follows the directory in and out of a subshell", () => {
  const paths = refs("(cd sub && ./a.sh); ./b.sh").map((r) => r.path);
  assert.deepEqual(paths, [resolve(dir, "sub", "a.sh"), resolve(dir, "b.sh")]);
  assert.equal(refs("cd $X; ./a.sh")[0]!.path, null);
  assert.equal(refs(`bash -c '. "$0"' x`)[0]!.path, null); // not the script itself
});
