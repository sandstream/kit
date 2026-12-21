import { it } from "node:test";
import assert from "node:assert/strict";
import { plainScript } from "./install-gate-script-text.js";

const vars = new Map<string, string[] | null>([
  ["F", ["--force"]],
  ["TWO", ["a", "b"]],
  ["WIDE", ["a b"]],
  ["NONE", null],
]);

it("takes comments out and writes known values in, line by line", () => {
  assert.equal(
    plainScript("a # b\n# c 'd\ngit push $F ${F}", vars),
    "a \n\ngit push --force --force",
  );
  assert.equal(plainScript(`x "$F" '$F' \\$F a#b`, vars), `x "--force" '$F' \\$F a#b`);
  assert.equal(plainScript("$TWO $WIDE $NONE $OTHER", vars), "$TWO $WIDE $NONE $OTHER");
});

it("leaves a here-document as it is", () => {
  const text = "cat <<'EOF'\n# $F\nEOF\n";
  assert.equal(plainScript(`${text}# x`, vars), text);
  assert.equal(plainScript("cat <<EOF\n# x\n", vars), "cat <<EOF\n\n");
});
