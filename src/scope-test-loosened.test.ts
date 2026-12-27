/** Tests made easier to pass (kit-research smenos-vs-kit): the assertion is still there, only weaker. */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { loosenedAssertions, loweredCoverage } from "./scope-test-loosened.js";

describe("loosenedAssertions", () => {
  it("lists a line that became easier to pass", () => {
    const easier: [string, string][] = [
      ["TOLERANCE = 1e-10", "TOLERANCE = 1e-1"],
      ["    assert score() >= 0.99", "    assert score() >= 0.10"],
      ["  expect(ms).toBeLessThan(2_000);", "  expect(ms).toBeLessThan(9_000);"],
      ["  expect(f()).toBeCloseTo(2, 10);", "  expect(f()).toBeCloseTo(2, 0);"],
      ["  expect(f()).toBe(2);", "  expect(f()).toBeDefined();"],
      ["  assert.equal(f(1), 2);", "  assert.ok(f(1));"],
      ["    assert f() == 2.0", "    assert f() == pytest.approx(2.0, abs=1)"],
    ].map(([a, b]) => [a!, b!]);
    for (const [before, after] of easier) {
      const found = loosenedAssertions(["x", before], [after, "y"]);
      assert.deepEqual(found, [`${before.trim()} → ${after.trim()}`]);
      assert.deepEqual(loosenedAssertions([after], [before]), [], `stricter: ${before}`);
    }
  });

  it("compares the whole first argument, commas included", () => {
    const before = "  assert.equal(price(10, 200), 0);";
    const quoted = '  assert.deepEqual(parse("a), b"), [1]);';
    const python = "    self.assertEqual(price(10, 200), 0)";
    const loosened: [string, string][] = [
      [before, "  assert.ok(price(10, 200));"],
      [before, '  assert.ok(price(10, 200), "a price");'],
      [quoted, '  assert.ok(parse("a), b"));'],
      [python, "    self.assertIsNotNone(price(10, 200))"],
    ];
    for (const [from, to] of loosened) assert.equal(loosenedAssertions([from], [to]).length, 1, to);
    // Another call is another check, not a looser one.
    assert.deepEqual(loosenedAssertions([before], ["  assert.ok(price(10, 300));"]), []);
    const other = "    self.assertIsNotNone(price(10, 300))";
    assert.deepEqual(loosenedAssertions([python], [other]), []);
  });

  it("leaves other changes alone", () => {
    const other: [string, string][] = [
      ["  expect(f()).toBe(2);", "  expect(f()).toBe(3);"],
      ["  expect(f()).toBe(2);", "  expect(g()).toBeDefined();"],
      ["  const five = () => 5;", "  const five = () => 3;"],
      ["  expect(a).not.toBeLessThan(3);", "  expect(a).not.toBeLessThan(4);"],
      ["  if (size > 416) return;", "  if (size > 320) return;"],
    ];
    for (const [before, after] of other)
      assert.deepEqual(loosenedAssertions([before], [after]), [], after);
    const moved = ["expect(a).toBeLessThan(3);", "expect(a).toBeLessThan(4);"];
    assert.deepEqual(loosenedAssertions(moved, [...moved].reverse()), []);
  });
});

it("loweredCoverage lists a lower minimum only", () => {
  assert.equal(loweredCoverage(["fail_under = 90"], ["fail_under = 40"]).length, 1);
  assert.equal(loweredCoverage(["  branches: 80,"], ["  branches: 70,"]).length, 1);
  assert.deepEqual(loweredCoverage(["fail_under = 40"], ["fail_under = 90"]), []);
});
