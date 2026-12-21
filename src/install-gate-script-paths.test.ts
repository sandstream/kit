import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { expandWord, type Scope } from "./install-gate-script-paths.js";
import { maskSubstitutions } from "./install-gate-script-subs.js";

const dir = resolve("/work");
const scope: Scope = {
  dir,
  home: homedir(),
  vars: new Map<string, string[] | null>([
    ["A", ["one"]],
    ["TWO", ["x", "y"]],
  ]),
  self: join(dir, "lib", "x.sh"),
  zero: join(dir, "main.sh"),
};
const expand = (word: string) => {
  const masked = maskSubstitutions(word);
  return expandWord(masked.text, scope, masked);
};

describe("expandWord: every value a word can have, or null", () => {
  const cases: [string, string[] | null][] = [
    [`"$A/b.sh"`, ["one/b.sh"]],
    ["'$A'", ["$A"]],
    ["$TWO.sh", ["x.sh", "y.sh"]],
    ["~/x", [`${homedir()}/x`]],
    [`"\${BASH_SOURCE[0]}"`, [join(dir, "lib", "x.sh")]],
    ["${BASH_SOURCE%/*}", [join(dir, "lib")]],
    [`$(CDPATH='' cd -- "$(dirname "$0")/lib" >/dev/null 2>&1 && pwd -P)`, [join(dir, "lib")]],
    ["${KIT_TEST_UNSET:-lib}", ["lib"]],
    ["$1", null],
    ["$(pick)", null],
  ];
  for (const [word, expected] of cases) it(word, () => assert.deepEqual(expand(word), expected));
});
