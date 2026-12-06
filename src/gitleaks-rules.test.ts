/**
 * gitleaks' rules as pinned data (kit-research `gitleaks-rules-as-pinned-data-vs-kit`, approved by
 * the owner): the interpreter's semantics against `detect/detect.go`, and the shipped data file's
 * guarantees (pinned header, MIT notice, only rules that compile on Node 22, no slow rule).
 * Credential-shaped strings are joined at run time so no scanner reads this file as a leak.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  compileGitleaksRules,
  fallbackGitleaksRules,
  GITLEAKS_MAX_BYTES,
  gitleaksRuleHits,
  readGitleaksRulesFile,
  SHARED_WITH_KIT,
  slowOnHostileInputs,
  type GitleaksRulesFile,
} from "./gitleaks-rules.js";
import { findSecrets } from "./utils/redactSecrets.js";

const ROOT = join(import.meta.dirname, "..");
const j = (...parts: string[]): string => parts.join("");

function data(rules: GitleaksRulesFile["rules"], allowlist: GitleaksRulesFile["allowlist"] = {}) {
  const file: GitleaksRulesFile = {
    source: { repo: "gitleaks/gitleaks", tag: "v0", version: "0", ref: "0", sha256: "0" },
    allowlist,
    rules,
    dropped: [],
  };
  return compileGitleaksRules(file);
}

type Rule = GitleaksRulesFile["rules"][number];
const TOKEN: Rule = { id: "tok", regex: ["\\btok_([a-z0-9]{12})\\b", ""] };
const T = j("tok", "_a1b2c3d4e5f6");
const hits = (rule: Partial<Rule>, path: string, text: string, global = {}) =>
  gitleaksRuleHits(data([{ ...TOKEN, ...rule }], global), path, text);
type Allow = NonNullable<Rule["allowlists"]>[number];
const allow = (a: Allow): Partial<Rule> => ({ allowlists: [a] });
const rx = (re: string): Allow => ({ regexes: [[re, ""]] });
const and: Allow = { paths: [["\\.bb$", ""]], ...rx("^a1"), condition: "AND" };
const or: Allow = { paths: [["\\.bb$", ""]], ...rx("^a1") };

/** [what, rule fields, path, text, global allowlist, reported]: detect/detect.go's semantics. */
const SEMANTICS: [string, Partial<Rule>, string, string, Allow, boolean][] = [
  ["a keyword in the text, any case", { keywords: ["TOK_"] }, "a", `x = ${T}`, {}, true],
  ["no keyword in the text", { keywords: ["absent"] }, "a", T, {}, false],
  ["entropy at or below the threshold", { entropy: 3 }, "a", j("tok", "_aaaaaabbbbbb"), {}, false],
  ["entropy above it, on the capture", { entropy: 3 }, "a", T, {}, true],
  ["a path filter that matches", { path: ["\\.php$", "i"] }, "src/a.PHP", T, {}, true],
  ["a path filter that does not", { path: ["\\.php$", "i"] }, "src/a.js", T, {}, false],
  ["a global allowlist path", {}, "x.lock", T, { paths: [["\\.lock$", ""]] }, false],
  ["a global allowlist regex on the secret", {}, "x", T, rx("^a1b2"), false],
  ["a global stopword, any case", {}, "x", T, { stopwords: ["C3D4"] }, false],
  ["a rule allowlist regex, secret target", allow(rx("^tok_")), "x", T, {}, true],
  ["match target", allow({ ...rx("^tok_"), regexTarget: "match" }), "x", T, {}, false],
  ["line target", allow({ ...rx("sample"), regexTarget: "line" }), "x", `${T} # sample`, {}, false],
  ["an AND allowlist, every check holds", allow(and), "r.bb", T, {}, false],
  ["an AND allowlist, the path does not", allow(and), "r.txt", T, {}, true],
  ["an OR allowlist, the regex alone", allow(or), "r.txt", T, {}, false],
  ["a line marked gitleaks:allow", {}, "x", `${T} // gitleaks:allow`, {}, false],
];

describe("gitleaksRuleHits: gitleaks' detector semantics", () => {
  for (const [what, rule, path, text, global, reported] of SEMANTICS) {
    it(`${reported ? "reports" : "skips"}: ${what}`, () => {
      assert.deepEqual(hits(rule, path, text, global), reported ? ["tok"] : []);
    });
  }

  it("takes secretGroup's capture when set (group 1 here has entropy 0)", () => {
    const two: Partial<Rule> = { id: "two", regex: ["(aa)-([a-z0-9]{12})", ""], entropy: 2 };
    assert.deepEqual(hits(two, "f", "aa-q1w2e3r4t5y6"), []);
    assert.deepEqual(hits({ ...two, secretGroup: 2 }, "f", "aa-q1w2e3r4t5y6"), ["two"]);
  });
});

describe("the shipped data file", () => {
  const file = readGitleaksRulesFile(join(ROOT, "src"));
  const raw = readFileSync(join(ROOT, "src", "gitleaks-rules.json"), "utf8");

  it("is copied next to the interpreter by the build, and names its tag, commit and SHA-256", () => {
    assert.equal(readFileSync(join(import.meta.dirname, "gitleaks-rules.json"), "utf8"), raw);
    assert.equal(file.source.repo, "gitleaks/gitleaks");
    assert.equal(file.source.tag, `v${file.source.version}`);
    assert.match(file.source.ref, /^[0-9a-f]{40}:config\/gitleaks\.toml$/);
    assert.match(file.source.sha256, /^[0-9a-f]{64}$/);
  });

  it("carries gitleaks' MIT notice, and nothing kit or gitleaks reads as a key", () => {
    const { license } = JSON.parse(raw) as { license: { spdx: string; text: string } };
    assert.equal(license.spdx, "MIT");
    assert.match(license.text, /^MIT License\n\nCopyright \(c\) \d{4} Zachary Rice\n/);
    assert.equal(findSecrets(raw).length, 0);
    const own = gitleaksRuleHits(compileGitleaksRules(file), "src/gitleaks-rules.json", raw);
    assert.deepEqual(own, []);
  });

  it("ships only rules whose regexes compile on this engine, and lists each dropped rule with a reason", () => {
    const set = compileGitleaksRules(file);
    assert.equal(set.rules.length, file.rules.length);
    assert.ok(file.rules.length > 150, `only ${file.rules.length} rules shipped`);
    for (const d of file.dropped) assert.ok(d.id && d.reason.trim(), JSON.stringify(d));
    for (const d of file.dropped) assert.ok(!file.rules.some((r) => r.id === d.id), d.id);
  });

  it("knows every shared rule id, and leaves the shared rules out of the fallback", () => {
    const known = new Set([...file.rules.map((r) => r.id), ...file.dropped.map((d) => d.id)]);
    const set = fallbackGitleaksRules();
    assert.ok(!(set instanceof Error), String(set));
    const running = new Set(set.rules.map((r) => r.id));
    const shared = Object.values(SHARED_WITH_KIT).flat();
    for (const id of shared) assert.ok(known.has(id) && !running.has(id), id);
    const unshipped = shared.filter((id) => !file.rules.some((r) => r.id === id));
    assert.deepEqual(unshipped, ["sendgrid-api-token"], "shared rules not on Node 22");
  });
});

describe("the shipped rules on hostile inputs (ReDoS guard)", () => {
  // RE2 is linear and V8 backtracks, so every shipped rule is timed on inputs built to backtrack.
  // A linear regex takes about 4x as long on 4x the input; the generator drops one that does not.
  // Timed in CPU time, not on the clock (but on Windows): a loaded CI runner's scheduler once hid
  // curl-auth-user's 16x growth behind a wall-clock ratio under 10 and failed the second test.
  const file = readGitleaksRulesFile(join(ROOT, "src"));
  const small = 8 * 1024;

  it("no rule's time grows faster than its input, and none is slow at the per-file cap", () => {
    const slow: string[] = [];
    for (const rule of file.rules) {
      const re = new RegExp(rule.regex[0], rule.regex[1] + "g");
      // The cap is 8x the larger probe: 500 ms here is about 4 s on a capped file.
      const verdict = slowOnHostileInputs(re, rule.keywords ?? [], small, 500);
      if (verdict) slow.push(`${rule.id}: ${verdict.reason} (${verdict.measured})`);
    }
    assert.deepEqual(slow, []);
    assert.equal(GITLEAKS_MAX_BYTES, 8 * 4 * small);
  });

  it("drops a regex that backtracks on hostile input (curl-auth-user's shape)", () => {
    const re = /\bcurl\b(?:[^\n]*|[^\n]*(?:[\r\n]{1,2}[^\n]*){1,5})[ \t\n\r](?:-u|--user)/g;
    assert.match(
      slowOnHostileInputs(re, ["curl"], small, 250)?.reason ?? "",
      /faster than its input|slower/,
    );
  });
});
