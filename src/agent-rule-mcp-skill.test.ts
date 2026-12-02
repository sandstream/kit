/**
 * kit-research `mcp-shipped-skills-vs-kit`: `kit agent-audit` listed `allow Skill(mcp__docs__*)` as
 * `[unclassified]` and in "lethal trifecta: unclassified grants". Claude Code's docs say that rule
 * approves "all versions" of the server's skills, so kit now names it and warns.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runRuleLedger } from "./agent-rule-ledger.js";
import { grantClass, isMcpSkillGrant, runAgentTrifecta } from "./agent-trifecta.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NAME = "agent rules: allow rules that approve every future MCP skill version";

function scratch(t: { after(fn: () => void): void }, permissions: Record<string, string[]>) {
  const dir = mkdtempSync(join(tmpdir(), "kit-mcp-skill-rule-"));
  t.after(() => rmTemp(dir));
  const home = join(dir, "home");
  const root = join(dir, "proj");
  mkdirSync(join(home, ".claude"), { recursive: true });
  mkdirSync(root, { recursive: true });
  writeFileSync(join(home, ".claude", "settings.json"), JSON.stringify({ permissions }));
  const managed = join(dir, "managed");
  const ledger = runRuleLedger(root, home, {}, { record: false, managedDirs: [managed] });
  return { ledger, trifecta: runAgentTrifecta(root, home) };
}

describe("agent-audit: allow Skill(mcp__<server>__*)", () => {
  it("names the rule as approving every future version, and warns", (t) => {
    const { ledger, trifecta } = scratch(t, { allow: ["Skill(mcp__docs__*)"] });
    const rule = ledger.rows.find((r) => r.rule === "Skill(mcp__docs__*)");
    assert.ok(rule);
    assert.doesNotMatch(rule.class, /unclassified/);
    assert.match(rule.class, /MCP server skills, every version/);
    const warn = ledger.results.find((r) => r.name === NAME);
    assert.equal(warn?.status, "warn");
    assert.match(
      warn?.detail ?? "",
      /Skill\(mcp__docs__\*\).*every version of that server's skills/,
    );
    assert.equal(
      trifecta.some((r) => r.name === "lethal trifecta: unclassified grants"),
      false,
    );
  });

  it("does not warn for an ask or deny rule, or a plugin skill", (t) => {
    const { ledger } = scratch(t, {
      ask: ["Skill(mcp__docs__*)"],
      deny: ["Skill(mcp__web__*)"],
      allow: ["Skill(my-plugin:deploy)"],
    });
    assert.equal(
      ledger.results.some((r) => r.name === NAME),
      false,
    );
  });

  it("classifies the grant as untrusted input written by the server's vendor", () => {
    assert.equal(isMcpSkillGrant("Skill(mcp__docs__*)"), true);
    assert.equal(isMcpSkillGrant("Skill(mcp__docs__pdf)"), true);
    assert.equal(isMcpSkillGrant("Skill(docs:pdf)"), false);
    assert.equal(isMcpSkillGrant("mcp__docs__search"), false);
    assert.equal(
      grantClass(["Skill(mcp__docs__*)"]),
      "untrusted input, MCP server skills, every version",
    );
  });
});
