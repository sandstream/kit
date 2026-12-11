import assert from "node:assert/strict";
import { test } from "node:test";
import { scan } from "./standards-javascript.test-support.js";
import { DEEP_FIXTURE } from "./standards-structure-fixture.test-support.js";

const PAPER_CASES = `
function sumOfPrimes(max: number) {
  let total = 0;
  OUT: for (let i = 1; i <= max; ++i) {
    for (let j = 2; j < i; ++j) {
      if (i % j == 0) {
        continue OUT;
      }
    }
    total += i;
  }
  return total;
}
function getWords(n: number) {
  switch (n) {
    case 1: return "one";
    case 2: return "a couple";
    default: return "lots";
  }
}
function mixed(a: boolean, b: boolean, c: boolean, d: boolean, e: boolean, f: boolean) {
  if (a && b && c || d || (e && f)) return 1;
  return 0;
}
function chain(a: boolean, b: boolean) {
  if (a) return 1;
  else if (b) return 2;
  else return 3;
}
function fact(n: number): number {
  return n ? n * fact(n - 1) : 1;
}
function guarded(a: boolean, b: boolean) {
  try { if (a) go(); } catch { if (b) go(); } finally { go(); }
}
function outer(xs: number[]) {
  return xs.map((x) => { if (x) return 1; return 0; });
}
declare function go(): void;
`;

function metrics(source: string) {
  const result = scan(source);
  assert.equal(result.didNotRun, false, result.issue);
  return new Map(
    result.findings.map(({ fn, nesting, cognitive }) => [
      fn.startsWith("(anonymous") ? "(anonymous)" : fn,
      [nesting, cognitive],
    ]),
  );
}

test("a function nested six deep has nesting depth 6 and cognitive complexity 21", () => {
  assert.deepEqual(metrics(DEEP_FIXTURE).get("deep"), [6, 21]);
});

test("scores the white paper's structures, each body on its own", () => {
  const found = metrics(PAPER_CASES);
  assert.deepEqual(found.get("sumOfPrimes"), [3, 7]);
  assert.deepEqual(found.get("getWords"), [1, 1]);
  // if +1; `&&` run +1; `||` run +1; parenthesised `&&` run +1.
  assert.deepEqual(found.get("mixed"), [1, 4]);
  // if, else if and else: +1 each, no nesting increment.
  assert.deepEqual(found.get("chain"), [1, 3]);
  // ?: +1 and direct recursion +1.
  assert.deepEqual(found.get("fact"), [1, 2]);
  // if +1; catch +1; if inside catch +2; try and finally add nothing.
  assert.deepEqual(found.get("guarded"), [2, 4]);
  // The callback is its own body: the enclosing function scores 0.
  assert.deepEqual(found.get("outer"), [0, 0]);
  assert.deepEqual(found.get("(anonymous)"), [1, 1]);
  assert.deepEqual(found.get("<module>"), [0, 0]);
});
