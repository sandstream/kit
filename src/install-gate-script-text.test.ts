import { it } from "node:test";
import assert from "node:assert/strict";
import { plainScript, withoutUncalled } from "./install-gate-script-text.js";

const vars = new Map<string, string[] | null>([
  ["F", ["--force"]],
  ["TWO", ["a", "b"]],
  ["WIDE", ["a b"]],
  ["NONE", null],
]);

it("takes comments out and writes known values in, line by line", () => {
  const text = "a # b\n# c 'd\ngit push $F ${F}";
  assert.equal(plainScript(text, vars), "a \n\ngit push --force --force");
  assert.equal(plainScript(`x "$F" '$F' \\$F a#b`, vars), `x "--force" '$F' \\$F a#b`);
  assert.equal(plainScript("$TWO $WIDE $NONE $OTHER", vars), "$TWO $WIDE $NONE $OTHER");
});

it("blanks a function that nothing calls, and one only that function calls", () => {
  const text = "a() {\n  x\n}\nb() {\n  a\n}\nc() {\n  y\n}\nc\n";
  assert.equal(withoutUncalled(text, [text]), "     \n   \n \n     \n   \n \nc() {\n  y\n}\nc\n");
  assert.equal(withoutUncalled(text, ["bash x.sh b", text]), text);
});
