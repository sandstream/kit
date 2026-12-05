/**
 * The gate on every move of the gitleaks rule pin: kit's secret corpus run through gitleaks' rules.
 * A rule for a vendor kit covers (`SHARED_WITH_KIT`) must report the label's positives and none of
 * its near-misses, except where `DISAGREEMENTS` says why; a new disagreement fails, and so does
 * one that no longer happens. A rule the fallback runs must report no corpus example at all: a
 * near-miss would be a false positive, and a positive means kit covers that vendor already.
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

/** Where gitleaks and kit's corpus disagree at the pin, as `<label> <missed|reported>: <why>`. */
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
    const sets = [
      [corpus.positives, "missed", true],
      [corpus.negatives, "reported", false],
    ] as const;
    for (const [examples, verb, want] of sets) {
      for (const e of examples) {
        const hit = gitleaksRuleHits(set, PATH, e.text).length > 0;
        if (hit !== want) found.push(`${label} ${verb}: ${e.why}`);
      }
    }
  }
  return found.sort();
}

describe(`gitleaks ${file.source.version} rules against kit's secret corpus`, () => {
  it("rules for vendors kit covers disagree with its corpus only where listed", () => {
    assert.deepEqual(sharedDisagreements(), Object.keys(DISAGREEMENTS).sort());
  });

  it("no rule the fallback runs reports any example from kit's corpus", () => {
    const fallback = fallbackGitleaksRules();
    assert.ok(!(fallback instanceof Error), String(fallback));
    const hits = SECRET_PATTERN_CORPUS.flatMap((c) =>
      [...c.positives, ...c.negatives].flatMap((e) =>
        gitleaksRuleHits(fallback, PATH, e.text).map((id) => `${id} on ${c.label}: ${e.why}`),
      ),
    );
    assert.deepEqual(hits, []);
  });
});
