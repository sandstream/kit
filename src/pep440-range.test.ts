import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { satisfiesSpecifier } from "./pep440-range.js";

describe("satisfiesSpecifier", () => {
  it("answers true inside the range and false outside it", () => {
    const cases: Array<[string, string, boolean]> = [
      ["0.115.6", ">=0.110", true],
      ["0.109.0", ">=0.110", false],
      ["1.4.5", ">=1.2,<2", true],
      ["2.0.0", ">=1.2,<2", false],
      ["2.31.0", "", true],
      ["1.4.5", "~=1.4.2", true],
      ["1.5.0", "~=1.4.2", false],
      ["1.2.7", "==1.2.*", true],
      ["1.3.0", "==1.2.*", false],
      ["1.3.0", "!=1.2.*", true],
      ["1.0", "==1.0.0", true],
      ["1.0", "!=1.0.0", false],
      ["2.9.0.post0", ">=2.8", true],
      ["2.1.0+cpu", ">=2.0", true],
      ["1.0", "(>=0.9)", true],
      ["1.0.0", "===1.0.0", true],
    ];
    for (const [v, spec, want] of cases)
      assert.equal(satisfiesSpecifier(v, spec), want, `${v} ${spec}`);
  });

  it("applies PEP 440's exclusions for pre- and post-releases at the bound", () => {
    assert.equal(satisfiesSpecifier("2.0rc1", "<2.0"), false);
    assert.equal(satisfiesSpecifier("1.0.post1", ">1.0"), false);
    assert.equal(satisfiesSpecifier("1.0a1", "<1.0a2"), true);
  });

  it("answers undefined, never true, for what it does not read", () => {
    for (const [v, spec] of [
      ["1.0.dev1", ">=0.1"],
      ["1!2.0", ">=1"],
      ["1.0", ">=1.0+local"],
      ["1.0", "~=1"],
      ["1.0", "^1.0"],
      ["1.0", ">=1.*"],
    ]) {
      assert.equal(satisfiesSpecifier(v, spec), undefined, `${v} ${spec}`);
    }
  });
});
