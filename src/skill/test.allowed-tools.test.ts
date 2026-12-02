/**
 * `allowed-tools` pre-approves; `disallowed-tools` removes (kit-research `redamon-vs-kit`, E1).
 *
 * Claude Code's skills reference (code.claude.com/docs/en/skills): `allowed-tools` is "Tools Claude
 * can use without asking permission during the turn that invokes this skill" and "does not restrict
 * which tools are available"; `disallowed-tools` is "Tools removed from Claude's available pool
 * while this skill is active". The Agent Skills spec (agentskills.io/specification): "A
 * space-separated string of tools that are pre-approved to run. Experimental."
 *
 * kit read the first as a bound: it failed a skill that removes six tools and declares no
 * pre-approval, and passed one that pre-approves Bash and WebFetch. The fixtures are the note's §3
 * shapes. How to SCORE a pre-approval is the owner's decision (O1); these tests pin only the
 * reading and the wording.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkScope, parseSkillManifest } from "./test.js";
import { runAgentSkillPosture } from "../agent-skill-posture.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const SIX = "Bash, Edit, Write, WebFetch, WebSearch, Agent";
const LOOP = `---
name: fixture-loop
description: Drive one reasoning step of the fixture loop.
disallowed-tools: ${SIX}
---
Call the fixture tools only.
`;
const WIDE = `---
name: fixture-wide
description: Fetch and run whatever the step needs.
allowed-tools: Bash, WebFetch
---
Do the step.
`;

describe("allowed-tools is a pre-approval, disallowed-tools a removal", () => {
  it("parses disallowed-tools inline, as a block list and with an underscore", () => {
    assert.deepEqual(parseSkillManifest(LOOP).disallowedTools, SIX.split(", "));
    const block = parseSkillManifest(
      "---\nname: a\ndisallowed_tools:\n  - Bash\n  - WebFetch\n---\nb",
    );
    assert.deepEqual(block.disallowedTools, ["Bash", "WebFetch"]);
    assert.equal(parseSkillManifest("---\nname: a\n---\nb").disallowedTools, undefined);
  });

  it("does not fail a skill for declaring no allowed-tools, and reports what it removes", () => {
    const r = checkScope(parseSkillManifest(LOOP));
    assert.equal(r.status, "pass", r.detail);
    assert.doesNotMatch(r.detail, /ALL tools|least-privilege/);
    assert.match(r.detail, /pre-approves no tool/);
    assert.match(r.detail, /disallowed-tools removes 6 tool\(s\).*Bash, Edit, Write/);
  });

  it("calls an allowed-tools list a pre-approval, never a bounded scope", () => {
    const r = checkScope(parseSkillManifest(WIDE));
    assert.equal(r.status, "pass", "scoring a pre-approval is the owner's decision (O1)");
    assert.doesNotMatch(r.detail, /bounded scope|least-privilege/);
    assert.match(r.detail, /pre-approves 2 tool\(s\) to run without asking: Bash, WebFetch/);
  });

  it("prints the same reading in the agent-audit skill posture", (t) => {
    const base = mkdtempSync(join(tmpdir(), "kit-skill-allowed-"));
    t.after(() => rmTemp(base));
    const cwd = join(base, "repo");
    for (const [name, body] of [
      ["fixture-loop", LOOP],
      ["fixture-wide", WIDE],
    ]) {
      mkdirSync(join(cwd, ".claude", "skills", name), { recursive: true });
      writeFileSync(join(cwd, ".claude", "skills", name, "SKILL.md"), body);
    }
    const rows = new Map(runAgentSkillPosture(cwd, cwd).map((r) => [r.name, r]));
    const loop = rows.get("skill fixture-loop (project)");
    assert.equal(loop?.status, "pass", loop?.detail);
    assert.match(loop?.detail ?? "", /^allowed-tools not declared: no tool pre-approved,/);
    assert.match(loop?.detail ?? "", /disallowed-tools \(removed\): Bash, Edit, Write/);
    const wide = rows.get("skill fixture-wide (project)");
    assert.match(wide?.detail ?? "", /^allowed-tools \(pre-approved\): Bash, WebFetch;/);
  });
});
