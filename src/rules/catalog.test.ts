import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { SECURITY_RULES, SELF_AUDIT_RULES, ruleForCheck } from "./catalog.js";

// Compiled to dist/rules/, so the repository root is two levels up.
const REPO = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const KIT_BLOB = "https://github.com/sandstream/kit/blob/";

/** The anchor GitHub gives a markdown heading: lowercase, punctuation dropped, spaces to hyphens. */
function githubAnchor(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
}

/** Fails with a reason unless `url` names a file on main that has a heading for its anchor. */
function assertLiveKitLink(url: string): void {
  const m = /^https:\/\/github\.com\/sandstream\/kit\/blob\/([^/]+)\/([^#]+)#(.+)$/.exec(url);
  assert.ok(m, `${url}: has the form ${KIT_BLOB}<branch>/<path>#<anchor>`);
  const [, branch, path, anchor] = m;
  assert.equal(branch, "main", `${url}: points at the default branch main`);
  const file = join(REPO, path);
  assert.ok(existsSync(file), `${url}: ${path} exists in the repository`);
  const anchors = readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => /^#{1,6}\s/.test(line))
    .map((line) => githubAnchor(line.replace(/^#{1,6}\s+/, "")));
  assert.ok(anchors.includes(anchor), `${url}: ${path} has a heading with anchor #${anchor}`);
}

describe("rules catalog", () => {
  const sources = new Set(["cwe", "owasp", "asvs", "kit"]);

  it("every entry is well-formed", () => {
    for (const [name, rule] of Object.entries(SECURITY_RULES)) {
      assert.ok(name.length > 0, "check name is non-empty");
      assert.ok(rule.id.length > 0, `${name}: id non-empty`);
      assert.ok(sources.has(rule.source), `${name}: known source (${rule.source})`);
      assert.ok(rule.ref.startsWith("https://"), `${name}: ref is an https URL`);
      assert.ok(rule.title.length > 0, `${name}: title non-empty`);
    }
  });

  it("looks up a mapped check", () => {
    const env = ruleForCheck(".env gitignored");
    assert.equal(env?.id, "CWE-538");
    assert.equal(env?.source, "cwe");

    const audit = ruleForCheck("npm audit");
    assert.equal(audit?.id, "OWASP-A06");

    const secrets = ruleForCheck("secrets scan");
    assert.equal(secrets?.id, "CWE-798");
  });

  it("returns undefined for an unmapped or unknown check", () => {
    assert.equal(ruleForCheck("license check"), undefined); // intentionally unmapped
    assert.equal(ruleForCheck("does not exist"), undefined);
  });

  it("every kit-native self-audit rule links to a live section of the kit docs", () => {
    const kitRules = Object.values(SELF_AUDIT_RULES).filter((r) => r.source === "kit");
    assert.ok(kitRules.length > 0, "the catalog has kit-native rules");
    for (const rule of kitRules) assertLiveKitLink(rule.ref);
  });

  it("every kit repository link in the catalog source is live", () => {
    const source = readFileSync(join(REPO, "src", "rules", "catalog.ts"), "utf8");
    const templates =
      source.match(/https:\/\/github\.com\/sandstream\/kit\/blob\/[^\s`"']+/g) ?? [];
    assert.ok(templates.length > 0, "catalog.ts holds at least one kit repository link");
    for (const template of templates) {
      // A template link resolves once per rule id it is built for.
      if (!template.includes("${")) {
        assertLiveKitLink(template);
        continue;
      }
      for (const rule of Object.values(SELF_AUDIT_RULES).filter((r) => r.source === "kit")) {
        const id = rule.id.replace(/^kit:/, "");
        assertLiveKitLink(template.replace("${id.toLowerCase()}", id.toLowerCase()));
      }
    }
  });
});
