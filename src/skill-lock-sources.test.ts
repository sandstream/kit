import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { globalLockPath, lockSources } from "./skill-lock-sources.js";
import { skillsCommand } from "./skill-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const github = (repo: string, more = {}) => ({
  source: repo,
  sourceUrl: `https://github.com/${repo}.git`,
  sourceType: "github",
  ...more,
});

/** The sources of `line` in a folder with `project` as its lock and `user` as the user's lock. */
function sources(
  t: { after(fn: () => void): void },
  line: string,
  project?: unknown,
  user?: unknown,
) {
  const dir = mkdtempSync(join(tmpdir(), "kit-skill-lock-"));
  t.after(() => rmTemp(dir));
  const write = (name: string, skills: unknown) =>
    writeFileSync(
      join(dir, name),
      typeof skills === "string" ? skills : JSON.stringify({ version: 1, skills }),
    );
  if (project !== undefined) write("skills-lock.json", project);
  if (user !== undefined) write("user.json", user);
  return lockSources(skillsCommand(line.split(" "))!, dir, join(dir, "user.json"));
}

describe("lockSources", () => {
  it("reads the branch for an update and the commit for a restore", (t) => {
    const lock = { one: github("o/r", { ref: "main", commit: "a".repeat(40) }) };
    assert.deepEqual(sources(t, "update", lock), {
      sources: [{ repo: "o/r", ref: "main", names: ["one"] }],
    });
    assert.deepEqual(sources(t, "install", lock), {
      sources: [{ repo: "o/r", ref: "a".repeat(40), names: ["one"] }],
    });
  });

  it("reads both lock files unless the command names one", (t) => {
    const locks = [{ one: github("o/r") }, { two: github("o/s", { skillName: "too" }) }] as const;
    const repos = (line: string) => {
      const read = sources(t, line, ...locks);
      return "sources" in read ? read.sources.map((s) => `${s.repo} ${s.names}`) : read.refused;
    };
    assert.deepEqual(repos("update -y"), ["o/r one", "o/s too"]);
    assert.deepEqual(repos("update -g"), ["o/s too"]);
    assert.deepEqual(repos("update -p"), ["o/r one"]);
    assert.deepEqual(repos("update TWO"), ["o/s too"]);
  });

  it("reads every skill of the repository with --discover", (t) => {
    assert.deepEqual(sources(t, "update --discover", { one: github("o/r") }), {
      sources: [{ repo: "o/r" }],
    });
  });

  it("skips skills installed from this machine", (t) => {
    const lock = { a: { source: "./a", sourceType: "local" }, b: { sourceType: "node_modules" } };
    assert.deepEqual(sources(t, "update", lock), { sources: [] });
  });

  it("refuses a website, another host, and a source that names two repositories", (t) => {
    const site = { source: "x.example.invalid", sourceType: "well-known" };
    for (const [entry, reason] of [
      [site, /"one" comes from x\.example\.invalid, which is not one GitHub repository/],
      [{ ...github("o/r"), sourceType: "well-known" }, /not one GitHub repository/],
      [{ source: "o/r", sourceUrl: "https://other.example/o/r.git" }, /other\.example/],
      [{ source: "o/r", sourceUrl: "https://github.com/o/other.git" }, /not one GitHub/],
      [{}, /an unnamed source/],
    ] as const) {
      const read = sources(t, "update", { one: entry });
      assert.match("refused" in read ? read.refused : "read", reason);
    }
    // Naming another skill leaves the website alone.
    const named = sources(t, "update two", { one: site, two: github("o/r") });
    assert.deepEqual(named, { sources: [{ repo: "o/r", names: ["two"] }] });
  });

  it("refuses no lock file and one that cannot be read", (t) => {
    const refusal = (project?: unknown) => {
      const read = sources(t, "update", project);
      return "refused" in read ? read.refused : "read";
    };
    assert.match(refusal(), /there is no lock file at .*skills-lock\.json or .*user\.json/);
    assert.match(refusal("{not json"), /cannot be read/);
    assert.match(refusal('{"skills":null}'), /cannot be read/);
  });

  it("finds the user's lock file as the CLI does", () => {
    assert.equal(globalLockPath({}, "home"), join("home", ".agents", ".skill-lock.json"));
    const moved = globalLockPath({ XDG_STATE_HOME: "state" }, "home");
    assert.equal(moved, join("state", "skills", ".skill-lock.json"));
  });
});
