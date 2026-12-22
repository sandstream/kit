import { it } from "node:test";
import assert from "node:assert/strict";
import { remembered } from "./install-gate-remembered.js";

it("asks once for the same text, and gives each caller an array of its own", () => {
  let asked = 0;
  const letters = remembered((text) => [String(++asked), ...text]);
  letters("ab").push("c");
  assert.deepEqual(letters("ab"), ["1", "a", "b"]);
});
