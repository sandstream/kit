import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  parseSkillManifest,
  skillInvocationPosture,
  checkContract,
  checkTrigger,
  checkScope,
  checkRegression,
  triggerKey,
  skillFingerprint,
  snapshotOf,
  testSkill,
  DISCLAIMED,
  type SkillManifest,
} from "./test.js";

const GOOD = `---
name: run-tests
description: Run the project's test suite before committing changes. Use when the user asks to test or verify.
allowed-tools: Read, Bash, Grep
---

# run-tests

## Intent
Run tests.

## Steps
1. Run the suite.
`;

describe("parseSkillManifest", () => {
  it("parses name, description, and inline allowed-tools", () => {
    const m = parseSkillManifest(GOOD);
    assert.equal(m.hasFrontmatter, true);
    assert.equal(m.name, "run-tests");
    assert.match(m.description!, /^Run the project's test suite/);
    assert.deepEqual(m.allowedTools, ["Read", "Bash", "Grep"]);
    assert.ok(m.body.includes("## Intent"));
  });

  // Regression: a description written as a YAML block scalar is the common real-world
  // shape (it is the longest field). Reading only the same-line value reported
  // "description missing" for a skill that declared one — a false finding in a gate.
  // Found by running `kit skill test` against a real published SKILL.md.
  it("parses a FOLDED (>) block-scalar description", () => {
    const m = parseSkillManifest(`---
name: shadowbroker
description: >
  Query the OSINT platform for real-time geospatial intelligence,
  place pins on the map, and generate reports.
allowed-tools: [Read]
---
body`);
    assert.equal(m.name, "shadowbroker");
    assert.equal(
      m.description,
      "Query the OSINT platform for real-time geospatial intelligence, place pins on the map, and generate reports.",
      "folded lines join with a space, no leading indent",
    );
    assert.deepEqual(m.allowedTools, ["Read"], "the key AFTER the block still parses");
  });

  it("parses a LITERAL (|) block-scalar description, and chomping indicators", () => {
    for (const ind of ["|", "|-", ">-", ">+", "|+"]) {
      const m = parseSkillManifest(`---
name: x
description: ${ind}
  First line.
  Second line.
---
body`);
      assert.equal(m.description, "First line. Second line.", `indicator ${ind}`);
    }
  });

  it("a block scalar ends at the next key, not at the end of frontmatter", () => {
    const m = parseSkillManifest(`---
description: >
  Only this belongs to the description.
name: after-the-block
allowed-tools: [Read]
---
body`);
    assert.equal(m.description, "Only this belongs to the description.");
    assert.equal(m.name, "after-the-block", "a later key is not swallowed by the block");
  });

  it("an empty block scalar stays absent-ish rather than becoming a bogus description", () => {
    const m = parseSkillManifest(`---
name: x
description: >
allowed-tools: [Read]
---
body`);
    assert.equal(m.description, "", 'empty, not the literal ">" indicator');
  });

  it("parses a YAML block-list allowed-tools", () => {
    const m = parseSkillManifest(`---
name: x
description: does a thing when asked
allowed-tools:
  - Read
  - Grep
---
body`);
    assert.deepEqual(m.allowedTools, ["Read", "Grep"]);
  });

  it("parses a bracketed inline list and strips quotes", () => {
    const m = parseSkillManifest(`---
name: x
description: "quoted desc that is long enough"
allowed-tools: ["Read", 'Bash']
---
body`);
    assert.deepEqual(m.allowedTools, ["Read", "Bash"]);
    assert.equal(m.description, "quoted desc that is long enough");
  });

  it("reports no frontmatter for a plain file (never throws)", () => {
    const m = parseSkillManifest("# just markdown\n\nno frontmatter here");
    assert.equal(m.hasFrontmatter, false);
    assert.equal(m.name, undefined);
    assert.equal(m.allowedTools, undefined);
    assert.ok(m.body.length > 0);
  });

  it("distinguishes absent allowed-tools from an empty one", () => {
    const absent = parseSkillManifest(`---
name: x
description: a description long enough to pass
---
body`);
    assert.equal(absent.allowedTools, undefined);
  });
});

describe("checkContract", () => {
  it("passes a well-formed manifest", () => {
    assert.equal(checkContract(parseSkillManifest(GOOD)).status, "pass");
  });
  it("fails without frontmatter", () => {
    assert.equal(checkContract(parseSkillManifest("# no fm")).status, "fail");
  });
  it("fails a non-slug name", () => {
    const m = parseSkillManifest(`---
name: Not A Slug
description: a description that is long enough
---
body`);
    assert.equal(checkContract(m).status, "fail");
  });
  it("fails a too-short description", () => {
    const m = parseSkillManifest(`---
name: x
description: short
---
body`);
    const r = checkContract(m);
    assert.equal(r.status, "fail");
    assert.match(r.detail, /description/);
  });
  it("fails an empty body", () => {
    const m = parseSkillManifest(`---
name: x
description: a description that is definitely long enough
---
`);
    assert.equal(checkContract(m).status, "fail");
  });
});

describe("triggerKey + checkTrigger", () => {
  it("normalizes descriptions to a stable key", () => {
    const a = parseSkillManifest(`---
name: a
description: "Run the Tests!"
---
b`);
    const b = parseSkillManifest(`---
name: b
description: run   the tests
---
b`);
    assert.equal(triggerKey(a), triggerKey(b));
  });

  it("passes when a trigger is declared and no siblings", () => {
    assert.equal(checkTrigger(parseSkillManifest(GOOD)).status, "pass");
  });

  it("fails with no description", () => {
    const m = parseSkillManifest(`---
name: x
---
body`);
    assert.equal(checkTrigger(m).status, "fail");
  });

  it("fails on a sibling trigger collision, ignores itself", () => {
    const m = parseSkillManifest(GOOD);
    const key = triggerKey(m);
    const collide = checkTrigger(m, [
      { name: "run-tests", triggerKey: key }, // itself — must be ignored
      { name: "other", triggerKey: key },
    ]);
    assert.equal(collide.status, "fail");
    assert.match(collide.detail, /other/);

    const ok = checkTrigger(m, [{ name: "unrelated", triggerKey: "something else" }]);
    assert.equal(ok.status, "pass");
  });
});

describe("checkScope (allowed-tools pre-approves)", () => {
  const withTools = (tools?: string): SkillManifest =>
    parseSkillManifest(`---
name: x
description: a description long enough to be valid
${tools === undefined ? "" : `allowed-tools: ${tools}`}
---
body`);

  it("passes when allowed-tools is absent: nothing is pre-approved", () => {
    const r = checkScope(withTools(undefined));
    assert.equal(r.status, "pass");
    assert.match(r.detail, /pre-approves no tool/);
  });
  it("fails on a wildcard", () => {
    assert.equal(checkScope(withTools("*")).status, "fail");
    assert.equal(checkScope(withTools("all")).status, "fail");
  });
  it("passes a pre-approval list", () => {
    const r = checkScope(withTools("Read, Grep"));
    assert.equal(r.status, "pass");
    assert.match(r.detail, /2 tool/);
  });
});

describe("skillFingerprint + checkRegression", () => {
  it("fingerprint is stable and ignores scope order (body equal)", () => {
    const a = parseSkillManifest(`---
name: x
description: a stable description here
allowed-tools: Read, Bash
---
body`);
    const b = parseSkillManifest(`---
name: x
description: a stable description here
allowed-tools: Bash, Read
---
body`);
    assert.equal(skillFingerprint(a), skillFingerprint(b));
  });

  it("fingerprint moves when the declared scope changes", () => {
    const a = parseSkillManifest(GOOD);
    const b = parseSkillManifest(GOOD.replace("Read, Bash, Grep", "Read"));
    assert.notEqual(skillFingerprint(a), skillFingerprint(b));
  });

  it("skips with no snapshot, passes on match, fails on drift", () => {
    const m = parseSkillManifest(GOOD);
    assert.equal(checkRegression(m, null).status, "skip");
    assert.equal(checkRegression(m, snapshotOf(m)).status, "pass");
    const stale = { ...snapshotOf(m), fingerprint: "sha256:deadbeefdeadbeef" };
    assert.equal(checkRegression(m, stale).status, "fail");
  });
});

describe("testSkill — the folded report", () => {
  it("ok when no check fails; always carries the three disclaimers", () => {
    const r = testSkill(parseSkillManifest(GOOD), {
      snapshot: snapshotOf(parseSkillManifest(GOOD)),
    });
    assert.equal(r.ok, true);
    assert.equal(r.hasSkips, false);
    assert.equal(r.checks.length, 4);
    assert.equal(r.disclaimed.length, 3);
    assert.deepEqual([...r.disclaimed].map((d) => d.id).sort(), [
      "negative-controls",
      "rubric",
      "scope-adherence",
    ]);
  });

  it("not ok when a check fails", () => {
    const r = testSkill(parseSkillManifest("# no frontmatter"));
    assert.equal(r.ok, false);
  });

  it("ok-but-hasSkips when only regression is skipped", () => {
    const r = testSkill(parseSkillManifest(GOOD)); // no snapshot
    assert.equal(r.ok, true);
    assert.equal(r.hasSkips, true);
  });

  it("rubric is permanently disclaimed (zero-LLM boundary)", () => {
    assert.ok(DISCLAIMED.some((d) => d.id === "rubric" && /never run by kit/.test(d.reason)));
  });
});

describe("agentskills.io invocation-control fields", () => {
  it("parses user-invokable + disable-model-invocation booleans (dash and underscore)", () => {
    const m = parseSkillManifest(
      "---\nname: x\ndescription: does a thing well enough\nuser-invokable: false\ndisable-model-invocation: true\n---\nbody",
    );
    assert.equal(m.userInvokable, false);
    assert.equal(m.disableModelInvocation, true);
    const m2 = parseSkillManifest(
      "---\nname: x\ndescription: does a thing well enough\nuser_invokable: true\ndisable_model_invocation: false\n---\nbody",
    );
    assert.equal(m2.userInvokable, true);
    assert.equal(m2.disableModelInvocation, false);
  });

  it("posture prints the spec defaults, marked as defaults, when neither field is declared", () => {
    const m = parseSkillManifest("---\nname: x\ndescription: does a thing well enough\n---\nbody");
    assert.equal(m.userInvokable, undefined);
    assert.equal(m.disableModelInvocation, undefined);
    assert.equal(skillInvocationPosture(m), "model-invocable (default), user-invokable (default)");
    assert.match(
      checkScope(m).detail,
      /\[model-invocable \(default\), user-invokable \(default\)\]$/,
    );
  });

  it("posture marks only the undeclared field as the default when one is declared", () => {
    const m = parseSkillManifest(
      "---\nname: x\ndescription: does a thing well enough\ndisable-model-invocation: true\n---\nb",
    );
    assert.equal(skillInvocationPosture(m), "model-invocation disabled, user-invokable (default)");
  });

  it("posture reports model-invocation disabled + not user-invokable", () => {
    const m = parseSkillManifest(
      "---\nname: x\ndescription: does a thing well enough\ndisable-model-invocation: true\nuser-invokable: false\n---\nbody",
    );
    assert.equal(skillInvocationPosture(m), "model-invocation disabled, not user-invokable");
  });
});

describe("invocation control: Claude Code's user-invocable spelling", () => {
  it("reads user-invocable: false, the field Claude Code documents", () => {
    const m = parseSkillManifest(
      "---\nname: x\ndescription: does a thing well enough\nuser-invocable: false\n---\nbody",
    );
    assert.equal(m.userInvokable, false);
    assert.equal(skillInvocationPosture(m), "model-invocable (default), not user-invokable");
  });

  it("still reads the user-invokable and user_invocable spellings", () => {
    for (const key of ["user-invokable", "user_invocable"]) {
      const m = parseSkillManifest(
        `---\nname: x\ndescription: d is long enough\n${key}: false\n---\nb`,
      );
      assert.equal(m.userInvokable, false, key);
    }
  });
});
