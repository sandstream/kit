import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  backtickBodies,
  expansionBodies,
  maskSubstitutions,
  substitutionBodies,
} from "./install-gate-substitutions.js";

const long = "x".repeat(20_000);

describe("substitutionBodies", () => {
  it("reads a body of any length", () => {
    assert.deepEqual(substitutionBodies(`echo $(npm i a ${long})`), [`npm i a ${long}`]);
    assert.deepEqual(substitutionBodies(`echo \`npm i a ${long}\``), [`npm i a ${long}`]);
  });

  it("reads the outer body as well as the inner one, inner first", () => {
    assert.deepEqual(substitutionBodies("echo $(npm i $(cat x) b)"), ["cat x", "npm i $() b"]);
  });

  it("matches parentheses, and a quoted one closes nothing", () => {
    assert.deepEqual(substitutionBodies("echo $(a (b) c)"), ["a (b) c"]);
    assert.deepEqual(substitutionBodies(`echo $(a ")" b) c`), [`a ")" b`]);
    assert.deepEqual(substitutionBodies("echo $(a \\) b) c"), ["a \\) b"]);
  });

  it("skips arithmetic, and not a subshell that opens a body", () => {
    assert.deepEqual(substitutionBodies("echo $((1 + (2 * i)))"), []);
    assert.deepEqual(substitutionBodies("echo $((a); (b))"), ["(a); (b)"]);
    assert.deepEqual(substitutionBodies("echo $(( $(a) + 1 ))"), ["a"]);
  });

  it("reads a body it cannot close to the end, and one after it", () => {
    assert.deepEqual(substitutionBodies("$(a # it's\n) $(b)"), ["b", "a # it's\n) $()"]);
  });

  it("returns an escaped nested backtick body unescaped too", () => {
    assert.ok(substitutionBodies("echo `echo \\`npm i x\\` y`").includes("echo `npm i x` y"));
  });

  it("returns no more text than it was given, however deep", () => {
    const deep = "$(a ".repeat(20_000) + ")".repeat(20_000);
    const total = substitutionBodies(deep).reduce((n, body) => n + body.length, 0);
    assert.ok(total <= deep.length + 60_000, `${total}`);
  });
});

describe("backtickBodies", () => {
  it("reads both pairings when a stray backtick stands far before a pair", () => {
    const bodies = backtickBodies(`'\`' ${long} \`npm i x\``);
    assert.ok(bodies.includes("npm i x"));
  });
});

describe("maskSubstitutions", () => {
  it("leaves numbered placeholders, inner ones first", () => {
    assert.deepEqual(
      maskSubstitutions("a $(b <(c)) d", "$<", (i) => `#${i}`),
      { masked: "a #1 d", bodies: ["c", "b #0"] },
    );
  });
});

describe("process substitution", () => {
  it("is read in both directions, and not in the text of a here-document", () => {
    assert.deepEqual(substitutionBodies(`tee >(a ${long}) <(b)`), [`a ${long}`, "b"]);
    assert.deepEqual(expansionBodies("<(a) $(b)"), ["b"]);
  });
});
