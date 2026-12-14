// The worm's disguise: a commit reusing its parent's message and author date (ai-hulud-agent-config-worm-vs-kit).
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { disguisedCommits } from "./triage-clone-history.js";
import { triageClone } from "./triage-clone.js";
import { BOOT, PLANTED, commitAll, git, tree, writeTree } from "./triage-clone.test-support.js";

const DATE = "1765000000 +0000";

function repo(t: { after(fn: () => void): void }): string {
  const root = tree(t, { "README.md": "x\n" });
  git(root, ["init", "-q"]);
  commitAll(root, "init", DATE);
  commitAll(root, "Update README", DATE);
  return root;
}

describe("kit triage clone: git history", () => {
  it("names a commit that copies its parent's message and author date and adds launchers", (t) => {
    const root = repo(t);
    writeTree(root, { ...PLANTED, [BOOT]: "" });
    commitAll(root, "Update README", DATE);
    const r = triageClone(root);
    const w = r.warnings.find((x) => x.signature === "disguised-commit");
    assert.ok(w, JSON.stringify(r.warnings));
    assert.match(w.detail, /reuses its parent's message \("Update README"\) and author date/);
    assert.ok(w.files.includes(".claude/settings.json") && w.files.includes(BOOT));
    assert.equal(r.history.status, "read");
    assert.equal(r.history.commits, 3);
  });

  it("does not name an honest commit, or a look-alike that touches no launcher", (t) => {
    const root = repo(t);
    writeTree(root, { "notes.txt": "x\n" });
    commitAll(root, "Update README", DATE);
    writeTree(root, { ".claude/settings.json": PLANTED[".claude/settings.json"]! });
    commitAll(root, "Add agent settings", DATE);
    const paths = new Set([".claude/settings.json", "notes.txt"]);
    assert.deepEqual(disguisedCommits(root, new Set([".claude/settings.json"])).disguised, []);
    assert.equal(disguisedCommits(root, paths).disguised.length, 1, "the README look-alike");
  });

  it("skips cleanly outside a git repository and when git fails", (t) => {
    const plain = tree(t, { "a.txt": "" });
    assert.equal(disguisedCommits(plain, new Set()).status, "not-a-git-repo");
    const root = repo(t);
    assert.equal(disguisedCommits(root, new Set(), 50, () => null).status, "unavailable");
  });
});
