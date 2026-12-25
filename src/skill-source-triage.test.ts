/**
 * Reading a repository's skills before they are installed. The repositories are local ones that git
 * is told to use for github.com (`url.<path>.insteadOf`), so the real fetch runs without a network.
 */
import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { pickSkills, triageSkillSource } from "./skill-source-triage.js";
import type { SkillSource } from "./skill-sources.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

let base: string;
const saved = process.env.GIT_CONFIG_GLOBAL;

const git = (dir: string, ...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.com", ...args], {
    cwd: dir,
    encoding: "utf8",
  }).trim();

/** Commits `files` to `o/<repo>`; a link is `{ link: target }`, stored without the file system. */
function commit(repo: string, files: Record<string, string | { link: string }>): string {
  const dir = join(base, "o", `${repo}.git`);
  if (!existsSync(dir)) {
    mkdirSync(dir, { recursive: true });
    git(dir, "init", "-q", "-b", "main");
    git(dir, "config", "uploadpack.allowAnySHA1InWant", "true");
  }
  for (const [path, body] of Object.entries(files)) {
    const full = join(dir, path);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, typeof body === "string" ? body : body.link);
    const hash = git(dir, "hash-object", "-w", "--no-filters", full);
    const mode = typeof body === "string" ? "100644" : "120000";
    git(dir, "update-index", "--add", "--cacheinfo", `${mode},${hash},${path}`);
  }
  git(dir, "commit", "-q", "-m", "files");
  return git(dir, "rev-parse", "HEAD");
}

const skill = (name: string, body = "") => `---\nname: ${name}\ndescription: d\n---\n${body}\n`;

/** Triages `source`; returns the verdict and each file the triage was given. */
async function read(source: SkillSource, output = "TRIAGE PASSED") {
  const files: Record<string, string> = {};
  let staged = "";
  const verdict = await triageSkillSource(source, async (type, target) => {
    assert.equal(type, "skill");
    staged = target;
    for (const entry of readdirSync(target, { recursive: true, withFileTypes: true })) {
      const full = join(entry.parentPath, entry.name);
      if (entry.isFile())
        files[relative(target, full).split(sep).join("/")] = readFileSync(full, "utf8");
    }
    return { type, target, output, passed: output === "TRIAGE PASSED" };
  });
  assert.ok(!staged || !existsSync(staged), "the copy is deleted");
  return { verdict, files };
}

before(() => {
  base = mkdtempSync(join(tmpdir(), "kit-skill-source-"));
  const config = join(base, "gitconfig");
  writeFileSync(
    config,
    `[url "${pathToFileURL(base).href}/"]\n  insteadOf = https://github.com/\n`,
  );
  process.env.GIT_CONFIG_GLOBAL = config;
});
after(() => {
  if (saved === undefined) delete process.env.GIT_CONFIG_GLOBAL;
  else process.env.GIT_CONFIG_GLOBAL = saved;
  rmTemp(base);
});

describe("triageSkillSource", () => {
  it("reads every skill at any depth, and only the picked one", async () => {
    commit("pack", {
      "README.md": "x",
      "skills/one/SKILL.md": skill("one"),
      "skills/one/run.mjs": "1;",
      "a/b/c/d/e/deep/SKILL.md": skill("deep"),
      "other/one/SKILL.md": skill("first"),
    });
    const all = await read({ repo: "o/pack" });
    assert.equal(all.verdict.decision, "pass");
    assert.match(all.verdict.reason, /read 3 skill\(s\) of o\/pack/);
    assert.equal(Object.keys(all.files).filter((f) => f.endsWith("SKILL.md")).length, 3);
    assert.deepEqual(Object.keys((await read({ repo: "o/pack", names: ["deep"] })).files), [
      "deep/SKILL.md",
    ]);
    const folder = await read({ repo: "o/pack", ref: "main", path: "skills/one" });
    assert.deepEqual(Object.keys(folder.files).sort(), ["one/SKILL.md", "one/run.mjs"]);
  });

  it("reads the branch or commit the command names, not the default branch", async () => {
    const old = commit("refs", { "s/SKILL.md": skill("s", "old") });
    commit("refs", { "s/SKILL.md": skill("s", "new") });
    assert.match((await read({ repo: "o/refs" })).files["s/SKILL.md"]!, /new/);
    assert.match((await read({ repo: "o/refs", ref: old })).files["s/SKILL.md"]!, /old/);
    const gone = await read({ repo: "o/refs", ref: "no-such-branch" });
    assert.match(gone.verdict.reason, /o\/refs#no-such-branch cannot be read: could not fetch it/);
    const option = await read({ repo: "o/refs", ref: "--upload-pack=x" });
    assert.match(option.verdict.reason, /branch or tag name cannot be read/);
  });

  it("leaves the caller's repository alone when a git hook exports GIT_DIR", async () => {
    const own = join(base, "own");
    mkdirSync(own);
    git(own, "init", "-q");
    commit("hooked", { "s/SKILL.md": skill("s") });
    process.env.GIT_DIR = join(own, ".git");
    try {
      assert.equal((await read({ repo: "o/hooked" })).verdict.decision, "pass");
    } finally {
      delete process.env.GIT_DIR;
    }
    assert.equal(existsSync(join(own, ".git", "FETCH_HEAD")), false);
  });

  it("reads what a link in a skill points at, and refuses a link out of the repository", async () => {
    commit("links", {
      "shared/lib/run.mjs": "linked;",
      "s/SKILL.md": skill("s"),
      "s/run.mjs": { link: "../shared/lib/run.mjs" },
      "s/lib": { link: "../shared/lib" },
      "s/broken": { link: "nothing" },
    });
    const { files } = await read({ repo: "o/links" });
    assert.equal(files["s/run.mjs"], "linked;");
    assert.equal(files["s/lib/run.mjs"], "linked;");
    for (const [i, link] of ["../../../etc/hosts", "/etc/hosts", "C:/x"].entries()) {
      commit(`out${i}`, { "s/SKILL.md": skill("s"), "s/x": { link } });
      const out = await read({ repo: `o/out${i}` });
      assert.match(out.verdict.reason, /s\/x links to a file outside the repository/, link);
    }
    commit("loop", { "s/SKILL.md": skill("s"), "s/a": { link: "b" }, "s/b": { link: "a" } });
    assert.match((await read({ repo: "o/loop" })).verdict.reason, /chain of links/);
  });

  it("refuses what did not pass, what has no skill and what cannot be fetched", async () => {
    commit("root", { "SKILL.md": skill("whole"), "bin/x.mjs": "1;" });
    const failed = await read(
      { repo: "o/root" },
      "Triage: skill x\n  x CRITICAL: bad\nTRIAGE FAILED",
    );
    assert.equal(failed.verdict.decision, "blocked");
    assert.match(failed.verdict.reason, /the skills of o\/root did not pass triage: CRITICAL: bad/);
    assert.ok(failed.files["whole/bin/x.mjs"], "the root skill is the whole repository");
    commit("empty", { "README.md": "x" });
    assert.match((await read({ repo: "o/empty" })).verdict.reason, /it has no SKILL\.md/);
    assert.match((await read({ repo: "o/none" })).verdict.reason, /could not fetch it/);
  });
});

describe("pickSkills", () => {
  const skills = ["a", "b", "c"].map((name) => ({ name, path: `skills/${name}` }));
  it("takes every skill when a name or the folder matches none", () => {
    assert.equal(pickSkills(skills, { repo: "o/r", names: ["a", "*"] }).length, 3);
    assert.equal(pickSkills(skills, { repo: "o/r", path: "elsewhere" }).length, 3);
    assert.equal(pickSkills(skills, { repo: "o/r", names: ["A"] }).length, 1);
  });
});
