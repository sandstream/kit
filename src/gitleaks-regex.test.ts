/**
 * gitleaks' Go RE2 regexes, rewritten for Node 22's RegExp only where both engines mean the same.
 * The constructs are the ones `config/gitleaks.toml` v8.30.1 uses (kit-research
 * `gitleaks-rules-as-pinned-data-vs-kit`, §3).
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";

import { translateGoRegex } from "./gitleaks-regex.js";

const reason = (go: string): string => {
  const t = translateGoRegex(go);
  return "dropped" in t ? t.dropped : "";
};

/** [Go regex, input, whether Go matches it]. */
const SAME_MEANING: [string, string, boolean][] = [
  ["(?i)abc", "ABC", true], // leading (?i) becomes the i flag
  ["^(?i:a+|b+|\\*+)$", "AAAA", true], // a (?i:…) group holding the whole pattern too
  ["^(?i:a+|b+|\\*+)$", "ab", false],
  ["abc(?:\\s|\\z)", "xabc", true], // \z holds only at the end of the input
  ["abc(?:\\s|\\z)", "abcd", false],
  ["a\\sb", "a\tb", true], // Go's \s is ASCII whitespace…
  ["a\\sb", "a b", false], // …so NBSP is not \s
  ["a[\\s]b", "a b", false],
  ["a\\Sb", "a b", true],
  ["a.b", "a\rb", true], // Go's . takes \r, JavaScript's does not
  ["a.b", "a\nb", false],
  ["(?s)a.b", "a\nb", true],
  ["pat[[:alnum:]]{3}", "patA1z", true], // POSIX class inside brackets
  ["pat[[:alnum:]]{3}", "pat-1z", false],
  ["[]a]", "]", true], // Go reads a first ] as a literal
];

const FLAG_GROUPS = ["p8e-(?i)[a-z0-9]{32}", "hf_(?i:[a-z]{34})", "(?i)x(?-i:Api)", "k(?s:.)+"];
const GO_ONLY = "\\pL \\p{Greek} \\x{263a} \\Qa.b\\E \\C a\\Z \\1 (?U)a+".split(" ");

describe("translateGoRegex", () => {
  it("rewrites what both engines can mean the same way", () => {
    for (const [go, input, match] of SAME_MEANING) {
      const t = translateGoRegex(go);
      assert.ok(!("dropped" in t), `${go}: ${reason(go)}`);
      assert.equal(
        new RegExp(t.source, t.flags).test(input),
        match,
        `${go} on ${JSON.stringify(input)}`,
      );
    }
    const named = translateGoRegex("(?P<key>[0-9]{4})");
    assert.ok(!("dropped" in named) && named.source === "(?<key>[0-9]{4})");
  });

  it("refuses scoped and mid-pattern flag groups: Node 22 has no RegExp modifiers", () => {
    for (const go of FLAG_GROUPS) {
      assert.match(reason(go), /scoped flag group/, go);
    }
  });

  it("refuses Go syntax JavaScript reads differently, and what does not compile", () => {
    for (const go of GO_ONLY) {
      assert.notEqual(reason(go), "", go);
    }
    assert.match(reason("[[:nope:]]"), /POSIX class/);
    assert.match(reason("a{2,1}"), /does not compile/);
  });

  it("names \\S inside a class as a limit: it keeps JavaScript's wider whitespace", () => {
    const t = translateGoRegex("[\\s\\S-]{64,}");
    assert.ok(!("dropped" in t) && t.limits.length === 1);
  });
});
