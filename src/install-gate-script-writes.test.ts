import { it } from "node:test";
import assert from "node:assert/strict";
import { fileChanges } from "./install-gate-script-writes.js";

const changes = (command: string, outputs: string[] = []) =>
  fileChanges(command.split(" "), outputs, (w) => [w], null).map((c) => c.path);

it("names the files a command writes", () => {
  assert.deepEqual(changes("tee a b"), ["a", "b"]);
  assert.deepEqual(changes("curl -o x.sh https://other.example/y"), ["x.sh"]);
  assert.deepEqual(changes("wget https://other.example/y.sh?z=1"), ["y.sh"]);
  assert.deepEqual(changes("sed -i s/a/b/ x.sh"), ["s/a/b/", "x.sh"]);
  assert.ok(changes("cp a.sh x.sh").includes("x.sh"));
  assert.deepEqual(changes("echo hi", ["x.sh"]), ["x.sh"]);
  assert.deepEqual(changes("sed s/a/b/ x.sh"), []);
  assert.deepEqual(changes("git status"), []);
});

it("names no file when a whole tree may change", () => {
  for (const c of ["git -C d pull", "tar xzf a.tgz", "unzip a.zip", "gh pr checkout 1"])
    assert.deepEqual(changes(c), [null], c);
});
