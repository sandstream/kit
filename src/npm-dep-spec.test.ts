import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { cmdTriage } from "./commands/triage.js";
import { npmDepTarget } from "./npm-dep-spec.js";

describe("npmDepTarget", () => {
  it("keeps the key for a registry range", () => {
    for (const spec of ["5.3.0", "^5.0.0", "~1.2", "latest", "*", ">=1 <2", ""]) {
      assert.deepEqual(npmDepTarget("express", spec), { kind: "registry", name: "express" });
    }
  });

  it("names the real package of an alias, not the key", () => {
    assert.deepEqual(npmDepTarget("lite", "npm:express@5.3.0"), {
      kind: "registry",
      name: "express",
    });
    assert.deepEqual(npmDepTarget("t", "npm:@scope/pkg@^1"), {
      kind: "registry",
      name: "@scope/pkg",
    });
    assert.deepEqual(npmDepTarget("t", "npm:express"), { kind: "registry", name: "express" });
  });

  it("calls git, URL and owner/repo specs remote", () => {
    for (const spec of [
      "github:expressjs/express",
      "expressjs/express",
      "expressjs/express#v5",
      "git+https://example.invalid/x.git",
      "git://example.invalid/x.git",
      "https://example.invalid/x.tgz",
      "gitlab:o/r",
      "npm:",
      "npm:bad name",
    ]) {
      assert.equal(npmDepTarget("x", spec).kind, "remote", spec);
    }
    assert.equal(npmDepTarget("x", 5).kind, "remote");
  });

  it("calls file, link, workspace and portal specs local", () => {
    for (const spec of ["file:vendor/x", "link:../x", "workspace:*", "portal:../x"]) {
      assert.deepEqual(npmDepTarget("x", spec), { kind: "local", spec });
    }
  });
});

describe("kit triage check-deps reads the spec, not only the key", () => {
  async function checkDeps(deps: Record<string, string>, receipts: string[]) {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), "kit-check-deps-")));
    const saved = { cwd: process.cwd(), argv: process.argv, error: console.error };
    const err: string[] = [];
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: deps }));
      const now = new Date().toISOString();
      writeFileSync(
        join(dir, ".kit-triage.jsonl"),
        receipts
          .map((target) =>
            JSON.stringify({ timestamp: now, type: "npm", target, sandbox: false, granter: "t" }),
          )
          .join("\n") + "\n",
      );
      execFileSync("git", ["init", "-q"], { cwd: dir });
      execFileSync("git", ["add", "package.json"], { cwd: dir });
      process.chdir(dir);
      process.argv = [process.execPath, "kit", "triage", "check-deps"];
      console.error = (...a: unknown[]) => void err.push(a.join(" "));
      const ok = await cmdTriage();
      return { ok, err: err.join("\n").replace(/\x1b\[[0-9;]*m/g, "") };
    } finally {
      process.chdir(saved.cwd);
      process.argv = saved.argv;
      console.error = saved.error;
      rmSync(dir, { recursive: true, force: true });
    }
  }

  it("does not let a receipt for the alias key clear the aliased package", async () => {
    const r = await checkDeps({ lite: "npm:express@5.3.0" }, ["lite"]);
    assert.equal(r.ok, false);
    assert.match(r.err, /npm:express {2}\(run: kit triage npm express\)/);
  });

  it("accepts a receipt for the aliased package", async () => {
    const r = await checkDeps({ lite: "npm:express@5.3.0" }, ["express"]);
    assert.equal(r.ok, true, r.err);
  });

  it("refuses a git or URL dependency even with a receipt for its key", async () => {
    const r = await checkDeps(
      { gh: "github:expressjs/express", tar: "https://example.invalid/x.tgz" },
      ["gh", "tar"],
    );
    assert.equal(r.ok, false);
    assert.match(r.err, /gh \(github:expressjs\/express\): no registry triage/);
    assert.match(r.err, /tar \(https:\/\/example\.invalid\/x\.tgz\): no registry triage/);
  });

  it("still gates a plain registry dependency by its name", async () => {
    assert.equal((await checkDeps({ express: "5.3.0" }, [])).ok, false);
    assert.equal((await checkDeps({ express: "5.3.0" }, ["express"])).ok, true);
  });
});
