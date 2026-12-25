import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readSkills } from "./install-gate-skills.js";
import { decideBashGate } from "./install-gate.js";

/** Gates `command`; the fake triage refuses each target in `bad`. */
async function gate(command: string, bad: string[] = []) {
  const asked: string[] = [];
  const verdict = await decideBashGate(command, {
    runTriage: async (type, target) => {
      asked.push(`${type}:${target}`);
      const passed = !bad.includes(target);
      return { type, target, passed, output: passed ? "TRIAGE PASSED" : "x CRITICAL: bad" };
    },
  });
  return { verdict, asked };
}

describe("gate-bash: the skills a Skills CLI command fetches", () => {
  it("triages the repository first, then its skills", async () => {
    const { verdict, asked } = await gate("npx skills add owner/repo --skill one");
    assert.equal(verdict.block, false);
    assert.deepEqual(asked, [
      "npm:skills",
      "repo:https://github.com/owner/repo",
      "skill:owner/repo",
    ]);
    const aged = await gate("npx skills add owner/repo", ["owner/repo"]);
    assert.equal(aged.verdict.block, true);
    assert.match(aged.verdict.reason, /skills of owner\/repo did not pass/);
    const repo = await gate("skills add owner/repo", ["https://github.com/owner/repo"]);
    assert.deepEqual(repo.asked, ["repo:https://github.com/owner/repo"], "nothing is fetched");
  });
});

describe("readSkills", () => {
  it("stops at the first source that does not pass", async () => {
    const seen: string[] = [];
    const verdicts = await readSkills(
      [{ repo: "o/a" }, { repo: "o/b" }, { repo: "o/c" }],
      undefined,
      async ({ repo }) => {
        seen.push(repo);
        return { tool: repo, decision: repo === "o/b" ? "blocked" : "pass", reason: "" };
      },
    );
    assert.deepEqual(seen, ["o/a", "o/b"]);
    assert.equal(verdicts.at(-1)!.decision, "blocked");
  });
});
