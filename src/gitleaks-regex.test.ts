/**
 * gitleaks' Go RE2 regexes, rewritten for Node 22's RegExp only where both engines mean the same.
 * The constructs below are the ones `config/gitleaks.toml` v8.30.1 uses (kit-research
 * `gitleaks-rules-as-pinned-data-vs-kit`, §3).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { translateGoRegex } from "./gitleaks-regex.js";

function js(go: string): RegExp {
  const t = translateGoRegex(go);
  assert.ok(!("dropped" in t), `dropped: ${"dropped" in t ? t.dropped : ""}`);
  return new RegExp(t.source, t.flags);
}

const dropReason = (go: string): string => {
  const t = translateGoRegex(go);
  return "dropped" in t ? t.dropped : "";
};

describe("translateGoRegex: mechanical rewrites", () => {
  it("turns a leading (?i) into the i flag", () => {
    const t = translateGoRegex("(?i)abc[a-z]{2}");
    assert.deepEqual(t, { source: "abc[a-z]{2}", flags: "i", limits: [] });
    assert.ok(js("(?i)abc").test("ABC"));
  });

  it("turns a (?i:…) group holding the whole pattern into the i flag", () => {
    const re = js("^(?i:a+|b+|\\*+)$");
    assert.equal(re.flags, "i");
    assert.ok(re.test("AAAA"));
    assert.ok(!re.test("ab"));
  });

  it("renames (?P<name> groups", () => {
    assert.equal(js("(?P<key>[0-9]{4})").exec("x1234")?.groups?.key, "1234");
  });

  it("holds \\z only at the end of the input, as Go does", () => {
    const re = js("abc(?:\\s|\\z)");
    assert.ok(re.test("xabc"));
    assert.ok(!re.test("abcd"));
  });

  it("gives \\s Go's ASCII whitespace, not JavaScript's Unicode set", () => {
    assert.ok(js("a\\sb").test("a\tb"));
    assert.ok(!js("a\\sb").test("a\u00a0b"), "NBSP is not \\s in Go");
    assert.ok(!js("a[\\s]b").test("a\u00a0b"));
    assert.ok(js("a\\Sb").test("a\u00a0b"));
  });

  it("lets . match \\r, as Go's does, but not \\n", () => {
    assert.ok(js("a.b").test("a\rb"));
    assert.ok(!js("a.b").test("a\nb"));
    assert.ok(js("(?s)a.b").test("a\nb"));
  });

  it("expands a POSIX class inside brackets", () => {
    const re = js("pat[[:alnum:]]{3}");
    assert.ok(re.test("patA1z"));
    assert.ok(!re.test("pat-1z"));
  });

  it("escapes a ] that Go reads as a literal first member", () => {
    assert.ok(js("[]a]").test("]"));
  });
});

describe("translateGoRegex: what it refuses", () => {
  it("refuses a mid-pattern (?i): Node 22 has no RegExp modifiers", () => {
    assert.match(dropReason("p8e-(?i)[a-z0-9]{32}"), /scoped flag group \(\?i\)/);
  });

  it("refuses scoped flag groups that do not hold the whole pattern", () => {
    assert.match(dropReason("hf_(?i:[a-z]{34})"), /\(\?i:/);
    assert.match(dropReason("(?i)x(?-i:[Aa]pi|API)"), /\(\?-i:/);
    assert.match(dropReason("kind:(?s:.)+"), /\(\?s:/);
  });

  it("refuses Go escapes JavaScript reads differently", () => {
    for (const go of ["\\pL", "\\p{Greek}", "\\x{263a}", "\\Qa.b\\E", "\\C", "a\\Z", "\\1"]) {
      assert.notEqual(dropReason(go), "", go);
    }
  });

  it("refuses ungreedy mode and an unknown POSIX class", () => {
    assert.match(dropReason("(?U)a+"), /\(\?U\)/);
    assert.match(dropReason("[[:nope:]]"), /POSIX class/);
  });

  it("refuses what does not compile", () => {
    assert.match(dropReason("a{2,1}"), /does not compile/);
  });
});

describe("translateGoRegex: limits it reports", () => {
  it("names \\S inside a class, which keeps JavaScript's wider whitespace", () => {
    const t = translateGoRegex("[\\s\\S-]{64,}");
    assert.ok(!("dropped" in t));
    assert.equal(t.limits.length, 1);
  });
});
