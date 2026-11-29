import assert from "node:assert/strict";
import { it } from "node:test";
import { quoteWord } from "./quoteWord.js";
import { shellSplit } from "./shellSplit.js";

it("round-trips a shell word containing spaces and apostrophes", () => {
  for (const word of ["", "plain/path", "team's shared home/kit"]) {
    assert.deepEqual(shellSplit(quoteWord(word)), [word]);
  }
});
