import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  bodiesIn,
  bodyAt,
  maskSubstitutions,
  unmask,
  withoutCasePatterns,
} from "./install-gate-script-subs.js";

describe("maskSubstitutions: one word per substitution", () => {
  it("keeps nested quotes and parentheses in one body", () => {
    const text = `D="$(cd "$(dirname "$0")" && pwd)"; x=\`date\``;
    const masked = maskSubstitutions(text);
    assert.deepEqual(
      masked.bodies.map((b) => b.body),
      [`cd "$(dirname "$0")" && pwd`, "date"],
    );
    assert.equal(unmask(masked.text, masked), text);
    assert.equal(bodiesIn(masked.text, masked).length, 2);
    assert.equal(bodyAt(masked.text, 3, masked)?.body, `cd "$(dirname "$0")" && pwd`);
  });
  it("stays fast on text built to make it search", () => {
    const started = process.cpuUsage(); // CPU time: a busy machine is not a slow gate
    for (const shape of ['"$(', "$(", "`", "(", 'x=$(a "$(b)")\n'])
      maskSubstitutions(shape.repeat(Math.floor(65_536 / shape.length)));
    assert.ok(process.cpuUsage(started).user < 5_000_000);
  });
});

describe("withoutCasePatterns", () => {
  it("blanks what a case matches, and keeps what it runs", () => {
    const text = `case "$1" in\n  a/*|./b.sh) ./c.sh ;;\n  "x y"|*[\\'\\"]*) d ;;\nesac\n(./e.sh)`;
    const left = withoutCasePatterns(text);
    assert.equal(left.length, text.length);
    assert.doesNotMatch(left, /b\.sh|x y/);
    assert.match(left, /\.\/c\.sh ;;[\s\S]*\(\.\/e\.sh\)/);
  });
});
