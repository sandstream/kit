/**
 * An unquoted frontmatter value that holds ": " is not valid YAML: the colon and space start a
 * mapping inside a plain scalar. `description: Use when: the user asks` is such a value, and a
 * harness with a real YAML parser may refuse to load the skill. `contract` passed it, because kit's
 * line parser took everything after the first colon as the value (kit-research
 * `extract-taste-skill-vs-kit`).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkContract, parseSkillManifest } from "./test.js";

const BODY = "\n\nDo the thing.\n";
const contract = (frontmatter: string) =>
  checkContract(parseSkillManifest(`---\nname: run-tests\n${frontmatter}---${BODY}`), {
    dirName: "run-tests",
  });

describe("contract: an unquoted value with ': ' is invalid YAML", () => {
  it("fails `description: Use when: the user asks` and says to quote it", () => {
    const r = contract("description: Use when: the user asks for the tests to run\n");
    assert.equal(r.status, "fail");
    assert.match(r.detail, /description/);
    assert.match(r.detail, /quote/);
  });
  it("fails a value that ends with a colon", () => {
    assert.equal(contract("description: Run the project's test suite when:\n").status, "fail");
  });
  it("fails the same shape in another key", () => {
    const r = contract("description: Run the project's test suite.\ncompatibility: needs: node\n");
    assert.equal(r.status, "fail");
    assert.match(r.detail, /compatibility/);
  });
  for (const [label, fm] of [
    ["a double-quoted value", 'description: "Use when: the user asks for the tests"\n'],
    ["a single-quoted value", "description: 'Use when: the user asks for the tests'\n"],
    ["a folded block scalar", "description: >\n  Use when: the user asks for the tests\n"],
    ["a literal block scalar", "description: |-\n  Use when: the user asks for the tests\n"],
    ["a URL (colon not followed by a space)", "description: Run the suite, see https://x.dev/a\n"],
    ["a colon inside a trailing comment", "description: Run the suite now # note: fine\n"],
    ["a block list item", "description: Run the suite now.\nallowed-tools:\n  - Bash(npm: test)\n"],
  ] as const) {
    it(`passes ${label}`, () => {
      const r = contract(fm);
      assert.equal(r.status, "pass", r.detail);
    });
  }
});
