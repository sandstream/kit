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
    source: { repo: "gitleaks/gitleaks", tag: "v0", version: "0", commit: "0", sha256: "0" },
    allowlist,
    rules,
    dropped: [],
  };
  return compileGitleaksRules(file);
}

const TOKEN = { id: "tok", regex: ["\\btok_([a-z0-9]{12})\\b", ""] as [string, string] };

describe("gitleaksRuleHits: gitleaks' detector semantics", () => {
  it("runs a rule only when one of its keywords is in the text, ignoring case", () => {
    const set = data([{ ...TOKEN, keywords: ["TOK_"] }]);
    assert.deepEqual(gitleaksRuleHits(set, "a.env", j("x = tok", "_a1b2c3d4e5f6")), ["tok"]);
    const noKeyword = data([{ ...TOKEN, keywords: ["absent"] }]);
    assert.deepEqual(gitleaksRuleHits(noKeyword, "a.env", j("tok", "_a1b2c3d4e5f6")), []);
  });

  it("skips a secret at or below the entropy threshold, measured on the capture group", () => {
    const set = data([{ ...TOKEN, entropy: 3 }]);
    assert.deepEqual(gitleaksRuleHits(set, "a", j("tok", "_aaaaaabbbbbb")), []);
    assert.deepEqual(gitleaksRuleHits(set, "a", j("tok", "_a1b2c3d4e5f6")), ["tok"]);
  });

  it("takes secretGroup's capture when set", () => {
    const rule = { id: "two", regex: ["(aa)-([a-z0-9]{12})", ""] as [string, string] };
    // Group 1 is "aa", whose entropy is 0; group 2 is random.
    assert.deepEqual(gitleaksRuleHits(data([{ ...rule, entropy: 2 }]), "f", "aa-q1w2e3r4t5y6"), []);
    const set = data([{ ...rule, entropy: 2, secretGroup: 2 }]);
    assert.deepEqual(gitleaksRuleHits(set, "f", "aa-q1w2e3r4t5y6"), ["two"]);
  });

  it("runs a rule with a path only on matching paths", () => {
    const set = data([{ ...TOKEN, path: ["\\.php$", "i"] }]);
    const text = j("tok", "_a1b2c3d4e5f6");
    assert.deepEqual(gitleaksRuleHits(set, "src/a.PHP", text), ["tok"]);
    assert.deepEqual(gitleaksRuleHits(set, "src/a.js", text), []);
  });

  it("honours the global allowlist's paths, regexes and stopwords", () => {
    const text = j("tok", "_a1b2c3d4e5f6");
    assert.deepEqual(
      gitleaksRuleHits(data([TOKEN], { paths: [["\\.lock$", ""]] }), "x.lock", text),
      [],
    );
    assert.deepEqual(gitleaksRuleHits(data([TOKEN], { regexes: [["^a1b2", ""]] }), "x", text), []);
    assert.deepEqual(gitleaksRuleHits(data([TOKEN], { stopwords: ["C3D4"] }), "x", text), []);
  });

  it("tests a rule allowlist's regexes against the secret, the match or the line", () => {
    const text = j("export tok", "_a1b2c3d4e5f6 # sample");
    const allow = (regexTarget?: "match" | "line", re = "sample") =>
      data([
        {
          ...TOKEN,
          allowlists: [{ regexes: [[re, ""]], ...(regexTarget ? { regexTarget } : {}) }],
        },
      ]);
    assert.deepEqual(gitleaksRuleHits(allow(), "x", text), ["tok"], "secret has no 'sample'");
    assert.deepEqual(gitleaksRuleHits(allow("line"), "x", text), []);
    assert.deepEqual(gitleaksRuleHits(allow("match", "^tok_"), "x", text), []);
    assert.deepEqual(gitleaksRuleHits(allow(undefined, "^tok_"), "x", text), ["tok"]);
  });

  it("needs every check of an AND allowlist, and any check of an OR one", () => {
    const text = j("tok", "_a1b2c3d4e5f6");
    const lists = (condition?: "AND") =>
      data([
        {
          ...TOKEN,
          allowlists: [
            {
              paths: [["\\.bb$", ""]],
              regexes: [["^a1", ""]],
              ...(condition ? { condition } : {}),
            },
          ],
        },
      ]);
    assert.deepEqual(gitleaksRuleHits(lists("AND"), "recipe.bb", text), []);
    assert.deepEqual(gitleaksRuleHits(lists("AND"), "recipe.txt", text), ["tok"]);
    assert.deepEqual(
      gitleaksRuleHits(lists(), "recipe.txt", text),
      [],
      "OR: the regex alone allows",
    );
    assert.deepEqual(gitleaksRuleHits(lists(), "recipe.bb", "nothing"), []);
  });

  it("skips a line marked gitleaks:allow", () => {
    const set = data([TOKEN]);
    assert.deepEqual(gitleaksRuleHits(set, "x", j("tok", "_a1b2c3d4e5f6 // gitleaks:allow")), []);
  });
});

describe("the shipped data file", () => {
  const file = readGitleaksRulesFile(join(ROOT, "src"));
  const raw = readFileSync(join(ROOT, "src", "gitleaks-rules.json"), "utf8");

  it("is what the build copies next to the compiled interpreter", () => {
    assert.equal(readFileSync(join(import.meta.dirname, "gitleaks-rules.json"), "utf8"), raw);
  });

  it("names its gitleaks tag, commit and the TOML's SHA-256", () => {
    assert.equal(file.source.repo, "gitleaks/gitleaks");
    assert.equal(file.source.tag, `v${file.source.version}`);
    assert.match(file.source.commit, /^[0-9a-f]{40}$/);
    assert.match(file.source.sha256, /^[0-9a-f]{64}$/);
  });

  it("carries gitleaks' MIT license text and copyright notice", () => {
    const license = (JSON.parse(raw) as { license: { spdx: string; text: string } }).license;
    assert.equal(license.spdx, "MIT");
    assert.match(license.text, /^MIT License/);
    assert.match(license.text, /Copyright \(c\) \d{4} Zachary Rice/);
    assert.match(
      license.text,
      /The above copyright notice and this permission notice shall be included/,
    );
  });

  it("ships only rules whose regexes compile on this engine, and lists each dropped rule with a reason", () => {
    const set = compileGitleaksRules(file);
    assert.equal(set.rules.length, file.rules.length);
    assert.ok(file.rules.length > 150, `only ${file.rules.length} rules shipped`);
    for (const d of file.dropped) assert.ok(d.id && d.reason.trim(), JSON.stringify(d));
    const ids = new Set(file.rules.map((r) => r.id));
    for (const d of file.dropped) assert.ok(!ids.has(d.id), `${d.id} is both shipped and dropped`);
  });

  it("holds nothing kit's own patterns read as a credential", () => {
    assert.deepEqual(
      findSecrets(raw).map((f) => f.label),
      [],
    );
  });

  it("names every shared rule it ships, and only shipped or dropped rule ids", () => {
    const known = new Set([...file.rules.map((r) => r.id), ...file.dropped.map((d) => d.id)]);
    const unknown = Object.values(SHARED_WITH_KIT)
      .flat()
      .filter((id) => !known.has(id));
    assert.deepEqual(unknown, []);
  });

  it("leaves the shared rules out of the fallback", () => {
    const set = fallbackGitleaksRules();
    assert.ok(!(set instanceof Error), String(set));
    const running = new Set(set.rules.map((r) => r.id));
    for (const id of Object.values(SHARED_WITH_KIT).flat()) assert.ok(!running.has(id), id);
  });
});

describe("the shipped rules on hostile inputs (ReDoS guard)", () => {
  // RE2 is linear and V8 backtracks, so every shipped rule is timed on inputs built to backtrack.
  // A linear regex takes about 4x as long on 4x the input; the generator drops one that does not.
  const file = readGitleaksRulesFile(join(ROOT, "src"));
  const small = 8 * 1024;

  it("no rule's time grows faster than its input, and none is slow at the per-file cap", () => {
    const slow: string[] = [];
    for (const rule of file.rules) {
      const re = new RegExp(rule.regex[0], rule.regex[1] + "g");
      // At the cap the input is 8x the larger probe: 500 ms here is about 4 s on a capped file, on a slow CI runner too.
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
