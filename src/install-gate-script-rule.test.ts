import { it } from "node:test";
import assert from "node:assert/strict";
import { NEXT_STEPS, type Refusal, type RefusalClass } from "./install-gate-next-step.js";
import { readingScriptFile, SCRIPT_RULE, warnsOnly } from "./install-gate-script-rule.js";

/** The classes that name no action: kit only knows that it does not know. */
const WARNS: RefusalClass[] = [
  "command substitution",
  "foreign source",
  "piped payload",
  "push whose target branch cannot be read",
  "source configuration",
  "unreadable nested command",
  "unsupported repository source",
  "wrapper option",
];

it("every class is refused in a script file, or on the short list that warns", () => {
  assert.deepEqual(Object.keys(SCRIPT_RULE).sort(), Object.keys(NEXT_STEPS).sort());
  const warns = Object.entries(SCRIPT_RULE).filter(([, rule]) => rule === "warn");
  assert.deepEqual(warns.map(([refusal]) => refusal).sort(), WARNS);
});

it("the class and `unread` decide, once per reason, and only inside a script file", async () => {
  const push: Refusal = { reason: "a", refusal: "force push" };
  const piped: Refusal = { reason: "b", refusal: "piped payload" };
  const branch: Refusal = { reason: "c", refusal: "discards uncommitted work", unread: true };
  const ask = () => [push, piped, branch, piped].map(warnsOnly);
  assert.deepEqual(ask(), [false, false, false, false]);
  const [one, two] = await Promise.all([
    readingScriptFile(async () => ask()),
    readingScriptFile(async () => warnsOnly(push)),
  ]);
  assert.deepEqual(one, { result: [false, true, true, true], unread: [piped, branch] });
  assert.deepEqual(two, { result: false, unread: [] });
});
