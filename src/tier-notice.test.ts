import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { tierNotice, EXECUTING_CATEGORIES, type JsonCheck } from "./cli-checks-shared.js";
import { checkTests } from "./check-tests.js";
import { CHECK_CATEGORIES } from "./check-run.js";

const check = (category: string): JsonCheck => ({
  name: `${category} check`,
  status: "pass",
  detail: "",
  category,
});

describe("tierNotice", () => {
  it("counts the tiers rather than asserting them, so it cannot go stale", () => {
    const notice = tierNotice([
      check("security/secrets"),
      check("security/supply-chain"),
      check("tests"),
    ]);
    assert.match(notice, /3 check\(s\)/);
    assert.match(notice, /3 inspect the code, none execute the code/);
  });

  it("says none execute the code when no executing category ran", () => {
    // The case that matters: a run made entirely of static checks must not leave the
    // reader thinking anything was actually run.
    const notice = tierNotice([check("security/secrets"), check("deploy")]);
    assert.match(notice, /2 inspect the code, none execute the code/);
  });

  it("names the runtime tier, so the limitation comes with its remedy", () => {
    assert.match(tierNotice([check("tests")]), /kit broker/);
  });

  it("returns nothing for an empty run — there is no scope to state", () => {
    assert.equal(tierNotice([]), "");
  });

  it("derives the split from the executing list, not from a hardcoded count", () => {
    // Proves the notice tracks the list it is given: a category in it counts as
    // executing, and a category absent from it counts as static. The default list is
    // empty today (pinned below), so the counting path is exercised with an explicit one.
    const executing = ["runs-the-code"];
    assert.match(
      tierNotice([check("runs-the-code")], executing),
      /0 inspect the code, 1 executes it/,
    );
    assert.match(
      tierNotice([check("runs-the-code"), check("runs-the-code"), check("x")], executing),
      /1 inspect the code, 2 execute it/,
    );
    assert.match(tierNotice([check("not-a-real-category")], executing), /1 inspect the code/);
  });
});

describe("EXECUTING_CATEGORIES", () => {
  it("is empty: no `kit check` dimension runs the code under test", () => {
    // Pinned, with the reason, so a category is added only when a check really runs code.
    // Measured per dimension (src/check-run.ts, checkRunToJsonChecks):
    //   tools / services: run a CLI's --version or auth status, never the repo's code;
    //   secrets, skills, hooks, lock: read files and env;
    //   web-search, deploy, upstream: query a provider or registry;
    //   security/*: git grep, npm audit, trufflehog, trivy, osv: all read text and metadata;
    //   tests: checkTests (src/check-tests.ts) looks for a sibling .test file and, with
    //          [tests] require_smoke = true, greps for an @smoke spec. It runs no test runner.
    // A check that does run a test runner must set this (or a per-row flag) when it lands.
    assert.deepEqual([...EXECUTING_CATEGORIES], []);
  });

  it("names only categories kit check can emit", () => {
    // A future entry must be a real dimension, or the count silently never moves.
    for (const cat of EXECUTING_CATEGORIES) {
      assert.ok((CHECK_CATEGORIES as readonly string[]).includes(cat), cat);
    }
  });
});

describe("tierNotice over real checkTests rows", () => {
  let dir: string;
  before(() => {
    dir = mkdtempSync(join(tmpdir(), "kit-tier-notice-"));
    mkdirSync(join(dir, "src"));
    writeFileSync(join(dir, "src", "a.ts"), "export const a = 1;\n");
    writeFileSync(join(dir, "src", "a.test.ts"), "// sibling\n");
  });
  after(() => rmSync(dir, { recursive: true, force: true }));

  it("counts a `tests` row as inspecting the code, because the check runs nothing", async () => {
    const rows: JsonCheck[] = (await checkTests({ cwd: dir, requireSmoke: true })).map((t) => ({
      name: t.name,
      status: t.status,
      detail: t.detail,
      category: t.category,
    }));
    assert.ok(rows.length >= 1);
    assert.ok(rows.every((r) => r.category === "tests"));
    assert.match(
      tierNotice(rows),
      new RegExp(`${rows.length} inspect the code, none execute the code`),
    );
  });
});
