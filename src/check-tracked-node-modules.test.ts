/**
 * kit-research stayclean-vs-kit: a force-added `node_modules/neutral-dep/` with an install script was
 * reported only as a neutral dependency-surface entry; nothing said node_modules was committed.
 */
import { describe, it, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { checkTrackedNodeModules } from "./check-tracked-node-modules.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function repo(t: TestContext, files: Record<string, string>, forceAdd: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-tracked-nm-"));
  t.after(() => rmTemp(dir));
  const git = (...args: string[]) =>
    execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.test", ...args], {
      cwd: dir,
      stdio: "ignore",
    });
  git("init", "-q");
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, ...rel.split("/"))), { recursive: true });
    writeFileSync(join(dir, ...rel.split("/")), text);
  }
  if (forceAdd.length) git("add", "-f", "--", ...forceAdd);
  return dir;
}

describe("kit check: tracked node_modules", () => {
  it("warns with the count and the node_modules folders that hold tracked files", async (t) => {
    const dir = repo(
      t,
      {
        ".gitignore": "node_modules/\n",
        "node_modules/neutral-dep/package.json": '{"scripts":{"install":"node x.js"}}\n',
        "node_modules/neutral-dep/x.js": "1\n",
        "packages/web/node_modules/a/index.js": "1\n",
        "node_modules/untracked/index.js": "1\n",
      },
      [
        ".gitignore",
        "node_modules/neutral-dep/package.json",
        "node_modules/neutral-dep/x.js",
        "packages/web/node_modules/a/index.js",
      ],
    );
    const [row, ...rest] = await checkTrackedNodeModules(dir);
    assert.equal(rest.length, 0);
    assert.equal(row?.status, "warn");
    assert.equal(row?.severity, "medium");
    assert.match(
      row!.detail,
      /^3 file\(s\) under node_modules\/ are committed .*: node_modules\/ \(2\), packages\/web\/node_modules\/ \(1\)$/,
    );
    assert.deepEqual(row!.files, ["node_modules/", "packages/web/node_modules/"]);
  });

  it("passes when nothing under node_modules/ is tracked, even if it exists on disk", async (t) => {
    const dir = repo(
      t,
      {
        ".gitignore": "node_modules/\n",
        "node_modules/a/index.js": "1\n",
        "src/node_modules.md": "x\n",
      },
      [".gitignore", "src/node_modules.md"],
    );
    const rows = await checkTrackedNodeModules(dir);
    assert.deepEqual(
      rows.map((r) => r.status),
      ["pass"],
    );
  });
});
