import { afterEach, beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { monkeySpec } from "./monkey-test-harness-spec.js";
import {
  PROJECT_RULES_FILE,
  projectRulesReady,
  validateProjectRules,
} from "./monkey-test-rules.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const rule = { id: "total", selector: "[data-total]", text: "^\\d+ kr$", plant: "-1 kr" };
const { text: _text, ...bare } = rule;

describe("monkey-test project rules: the file", () => {
  it("accepts a required text, a forbidden text, roles and a flow", () => {
    const rules = [
      rule,
      { id: "nan", selector: "body", forbid: "NaN", plant: "NaN kr", roles: ["public"] },
      { ...rule, id: "pay", flow: "money" },
    ];
    assert.equal(validateProjectRules({ rules }).length, 3);
  });
  const refused: [string, unknown, RegExp][] = [
    ["no rules", {}, /non-empty list/],
    ["an empty list", { rules: [] }, /non-empty list/],
    ["no selector", { rules: [{ ...rule, selector: " " }] }, /total: needs an id and a selector/],
    ["no id", { rules: [{ ...rule, id: "" }] }, /rule 1: needs an id/],
    ["the same id twice", { rules: [rule, rule] }, /used twice/],
    ["neither pattern", { rules: [bare] }, /exactly one of text and forbid/],
    ["both patterns", { rules: [{ ...rule, forbid: "x" }] }, /exactly one/],
    ["no planted fault", { rules: [{ ...rule, plant: undefined }] }, /needs plant/],
    ["a plant the rule accepts", { rules: [{ ...rule, plant: "5 kr" }] }, /accepts its own plant/],
    [
      "a required text for the page",
      { rules: [{ ...rule, selector: "body" }] },
      /specific selector/,
    ],
    ["a bad pattern", { rules: [{ ...rule, text: "(" }] }, /regular expression/i],
    ["an unknown flow", { rules: [{ ...rule, flow: "pay" }] }, /flow must be/],
    ["roles that are no list", { rules: [{ ...rule, roles: "public" }] }, /roles must be a list/],
  ];
  for (const [name, value, why] of refused) {
    it(`refuses ${name}`, () => assert.throws(() => validateProjectRules(value), why));
  }
});

describe("monkey-test project rules: before a run", () => {
  let dir = "";
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), body);
  };
  beforeEach(() => (dir = mkdtempSync(join(tmpdir(), "kit-monkey-rules-"))));
  afterEach(() => rmTemp(dir));

  it("asks nothing of a project without rules", async () => {
    assert.deepEqual(await projectRulesReady(dir), { count: 0, finding: null });
  });
  it("counts the rules when the generated spec checks them", async () => {
    write(PROJECT_RULES_FILE, JSON.stringify({ rules: [rule] }));
    write("tests/monkey/monkey.spec.ts", monkeySpec("//\n"));
    assert.deepEqual(await projectRulesReady(dir), { count: 1, finding: null });
  });
  it("stops the run on a bad file, and on a spec from before the rules", async () => {
    write(PROJECT_RULES_FILE, "{");
    assert.equal((await projectRulesReady(dir)).finding?.title, "Project rules invalid");
    write(PROJECT_RULES_FILE, JSON.stringify({ rules: [rule] }));
    write("tests/monkey/monkey.spec.ts", "// older\n");
    const { finding } = await projectRulesReady(dir);
    assert.equal(finding?.title, "Project rules would not be checked");
    assert.match(finding!.fix, /init --force/);
  });
});
