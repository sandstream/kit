/**
 * The gate on every move of the gitleaks rule pin: kit's secret corpus
 * (`utils/redactSecrets-corpus.test-support.ts`) run through gitleaks' rules.
 *
 *   1. A rule for a vendor kit covers (`SHARED_WITH_KIT`) must report the label's positives and
 *      none of its near-misses. Where it does not, the disagreement is listed in `DISAGREEMENTS`
 *      with the reason, exactly: a new one fails (the pin move brings a regression, or a rule kit
 *      should look at), and so does one that no longer happens (remove it, the rule improved).
 *   2. A rule the fallback runs must report no near-miss of any kit label: each would be a false
 *      positive in `kit check`.
 *   3. A rule the fallback runs must report no positive of a kit label either. One that does is a
 *      vendor kit already covers, and belongs in `SHARED_WITH_KIT` so kit's own rules decide.
 *
 * The rules not on Node 22 (`dropped`) are not measured: they do not ship.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { join } from "node:path";

import {
  compileGitleaksRules,
  fallbackGitleaksRules,
  gitleaksRuleHits,
  readGitleaksRulesFile,
  SHARED_WITH_KIT,
  type GitleaksRuleSet,
} from "./gitleaks-rules.js";
import { SECRET_PATTERN_CORPUS } from "./utils/redactSecrets-corpus.test-support.js";

const file = readGitleaksRulesFile(join(import.meta.dirname, "..", "src"));
const shipped = compileGitleaksRules(file);
const only = (ids: readonly string[]): GitleaksRuleSet => ({
  ...shipped,
  rules: shipped.rules.filter((r) => ids.includes(r.id)),
});
/** A path the global allowlist does not skip and no rule's path filter selects. */
const PATH = "corpus.txt";

/**
 * Where gitleaks' rule and kit's corpus disagree, at the pinned tag. Keyed
 * `<kit label> <missed|reported>: <the corpus example's why>`.
 */
const DISAGREEMENTS: Record<string, string> = {
  "github-server-token missed: stateless installation token (all since 2026-10-02)":
    "github-app-token is (?:ghu|ghs)_ plus 36 base62; it has no ghs_<app id>_<JWT> shape (unchanged on master 2026-10-23)",
  "aws-access-key missed: AWS's documented example access key id":
    "aws-access-token allowlists every key ending in EXAMPLE; kit redacts it and skips only the exact documented values in the fallback",
  "slack-token missed: Slack's example token":
    "gitleaks' Slack rules want numeric id segments of fixed lengths that Slack's printed example does not have",
  "slack-token missed: workflow token": "gitleaks has no rule for xwfp- tokens",
  "slack-app-token missed: rotating app-level token":
    "slack-app-token is xapp- only; it has no xoxe.xapp- shape",
  "ai-api-key missed: Anthropic API key":
    "anthropic-api-key wants sk-ant-api03- plus 93 characters ending in AA; kit's example is a shorter fake body",
  "ai-api-key missed: OpenAI project key":
    "openai-api-key wants the T3BlbkFJ marker inside the key; kit's example is a fake body without it",
  "openai-key missed: legacy user key":
    "openai-api-key wants the T3BlbkFJ marker inside the key; kit's example is a fake body without it",
  "stripe-key reported: body shorter than 20":
    "stripe-access-token takes a body of 10 to 99 characters; kit requires 20",
  "stripe-key reported: mode is neither test nor live":
    "stripe-access-token also takes a prod mode, which Stripe's key docs do not list",
};

function sharedDisagreements(): string[] {
  const found: string[] = [];
  for (const [label, ids] of Object.entries(SHARED_WITH_KIT)) {
    const set = only(ids);
    if (!set.rules.length) continue;
    const corpus = SECRET_PATTERN_CORPUS.find((c) => c.label === label);
    assert.ok(corpus, `SHARED_WITH_KIT names ${label}, which has no corpus entry`);
    for (const p of corpus.positives) {
      if (!gitleaksRuleHits(set, PATH, p.text).length) found.push(`${label} missed: ${p.why}`);
    }
    for (const n of corpus.negatives) {
      if (gitleaksRuleHits(set, PATH, n.text).length) found.push(`${label} reported: ${n.why}`);
    }
  }
  return found.sort();
}

describe(`gitleaks ${file.source.version} rules against kit's secret corpus`, () => {
  it("rules for vendors kit covers disagree with its corpus only where listed", () => {
    assert.deepEqual(sharedDisagreements(), Object.keys(DISAGREEMENTS).sort());
    for (const why of Object.values(DISAGREEMENTS)) assert.ok(why.trim());
  });

  it("no rule the fallback runs reports a near-miss from kit's corpus", () => {
    const fallback = fallbackGitleaksRules();
    assert.ok(!(fallback instanceof Error), String(fallback));
    const hits = SECRET_PATTERN_CORPUS.flatMap((c) =>
      c.negatives.flatMap((n) =>
        gitleaksRuleHits(fallback, PATH, n.text).map((id) => `${id} on ${c.label}: ${n.why}`),
      ),
    );
    assert.deepEqual(hits, []);
  });

  it("no rule the fallback runs reports a kit positive: those vendors belong to SHARED_WITH_KIT", () => {
    const fallback = fallbackGitleaksRules();
    assert.ok(!(fallback instanceof Error), String(fallback));
    const hits = SECRET_PATTERN_CORPUS.flatMap((c) =>
      c.positives.flatMap((p) =>
        gitleaksRuleHits(fallback, PATH, p.text).map((id) => `${id} on ${c.label}: ${p.why}`),
      ),
    );
    assert.deepEqual(hits, []);
  });

  it("lists the shared rules that do not ship on Node 22, so the gap is visible", () => {
    const ids = new Set(file.rules.map((r) => r.id));
    const missing = Object.values(SHARED_WITH_KIT)
      .flat()
      .filter((id) => !ids.has(id));
    assert.deepEqual(missing, ["sendgrid-api-token"]);
  });
});
