import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { withoutBlockWords } from "./install-gate-block-words.js";

describe("withoutBlockWords", () => {
  it("starts at the command a block runs", () => {
    for (const text of [
      "rm x",
      "( rm x )",
      "((rm x))",
      "{ rm x",
      "! rm x",
      "then rm x",
      "do { rm x",
      "f() { rm x",
      "function f { rm x",
      "case a in a) rm x",
      "*.js|b) rm x",
    ])
      assert.equal(withoutBlockWords(text), "rm x", text);
  });

  it("leaves a command that only looks like a block", () => {
    for (const text of [
      "done",
      "iffy x",
      "dot -Tsvg a",
      "echo $(date)",
      "echo '(rm x)'",
      "a=1 rm x",
    ])
      assert.equal(withoutBlockWords(text), text);
  });
});
