import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readSkills, skillsPlan } from "./install-gate-skills.js";
import { decideBashGate } from "./install-gate.js";
import { skillsCommand } from "./skill-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

type Context = { after(fn: () => void): void };

/** A project whose lock file holds one skill per repository. */
function project(t: Context, repos: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-gate-skills-"));
  t.after(() => rmTemp(dir));
  const skills = Object.fromEntries(
    repos.map((source, i) => [`s${i}`, { source, sourceType: "github" }]),
  );
  writeFileSync(join(dir, "skills-lock.json"), JSON.stringify({ skills }));
  return dir;
}

/** Gates `command` in `cwd`; the fake triage refuses each target in `bad`. */
async function gate(command: string, cwd?: string, bad: string[] = []) {
  const asked: string[] = [];
  const verdict = await decideBashGate(
    command,
    {
      runTriage: async (type, target) => {
        asked.push(`${type}:${target}`);
        const passed = !bad.includes(target);
        return { type, target, passed, output: passed ? "TRIAGE PASSED" : "x CRITICAL: bad" };
      },
    },
    cwd,
  );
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
    const aged = await gate("npx skills add owner/repo", undefined, ["owner/repo"]);
    assert.equal(aged.verdict.block && aged.verdict.refusal, "unread skill files");
    assert.match(aged.verdict.reason, /skills of owner\/repo did not pass/);
    const repo = await gate("skills add owner/repo", undefined, ["https://github.com/owner/repo"]);
    assert.deepEqual(repo.asked, ["repo:https://github.com/owner/repo"], "nothing is fetched");
  });

  it("gates an update and a restore as an install", async (t) => {
    const dir = project(t, ["owner/repo"]);
    for (const command of [
      "npx skills update -p -y",
      "skills upgrade -p",
      "npx skills update s0 -p",
      "npx skills experimental_install",
      "skills install",
    ]) {
      const { verdict, asked } = await gate(command, dir);
      assert.equal(verdict.block, false, `${command}: ${verdict.reason}`);
      assert.deepEqual(asked.slice(-2), ["repo:https://github.com/owner/repo", "skill:owner/repo"]);
      assert.equal((await gate(command, dir, ["owner/repo"])).verdict.block, true, command);
    }
  });

  it("follows a leading cd, and refuses a folder it cannot tell", async (t) => {
    const dir = project(t, ["owner/repo"]);
    mkdirSync(join(dir, "sub"));
    assert.equal((await gate("cd .. && skills update -p", join(dir, "sub"))).verdict.block, false);
    for (const command of [
      "cd $X && skills update -p",
      "true && cd sub && skills update -p",
      "HOME=/x skills update -g",
      "cd sub && skills update -p",
    ])
      assert.equal((await gate(command, dir)).verdict.block, true, command);
    assert.equal((await gate("skills update -p")).verdict.block, true, "no folder");
  });

  it("leaves commands that fetch nothing", async (t) => {
    const dir = project(t, ["owner/repo"]);
    for (const command of ["skills check", "skills list", "skills remove s0"]) {
      const { verdict, asked } = await gate(command, dir);
      assert.equal(verdict.block, false, command);
      assert.deepEqual(asked, [], command);
    }
  });
});

describe("skillsPlan and readSkills", () => {
  it("refuses more repositories than it reads", (t) => {
    const dir = project(
      t,
      Array.from({ length: 11 }, (_, i) => `owner/r${i}`),
    );
    const plan = (line: string) => skillsPlan([skillsCommand(line.split(" "))!], line, dir);
    const all = plan("update -p");
    assert.match("refused" in all ? all.refused : "", /11 repositories, more than 10/);
    assert.ok("sources" in plan("update s1 s2 -p"));
  });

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
