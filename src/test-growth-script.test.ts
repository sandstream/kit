import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { git } from "./post-pull-audit.test-support.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const SCRIPT = join(root, "scripts", "test-growth.mjs");

interface Result {
  ok: boolean;
  net: number;
  limit: number;
  reasons: string[];
  message: string;
}
interface Lib {
  checkTestGrowth(o: { cwd: string; base?: string; limit?: number }): Result;
  netTestLines(numstat: string): number;
  growthReasons(messages: string): string[];
}

async function lib(): Promise<Lib> {
  return (await import(pathToFileURL(SCRIPT).href)) as Lib;
}

const lines = (n: number) => Array.from({ length: n }, (_, i) => `// line ${i}`).join("\n") + "\n";

let repo: string;

function commit(message: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(repo, path)), { recursive: true });
    writeFileSync(join(repo, path), content);
  }
  git(repo, "add", "-A");
  git(repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", message);
}

/** A fresh branch off `main` holding `files`, committed with `message`. */
function branch(name: string, message: string, files: Record<string, string>): void {
  git(repo, "checkout", "-q", "-b", name, "main");
  commit(message, files);
}

before(() => {
  repo = mkdtempSync(join(tmpdir(), "kit-test-growth-"));
  git(repo, "init", "-q", "-b", "main");
  git(repo, "config", "commit.gpgsign", "false");
  commit("base", { "src/a.test.ts": lines(50), "src/a.ts": lines(10) });
});

after(() => rmTemp(repo));

describe("test-growth cap (fixture git repo)", () => {
  it("passes a change under the cap, counting only test files", async () => {
    const { checkTestGrowth } = await lib();
    branch("small", "small", { "src/b.test.ts": lines(300), "src/big.ts": lines(900) });
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, true);
    assert.equal(r.net, 300);
  });

  it("fails over the cap without a Test-Growth trailer", async () => {
    const { checkTestGrowth } = await lib();
    branch("big", "add tests", {
      "src/c.test.ts": lines(350),
      "src/d/e.test-support.ts": lines(100),
    });
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, false);
    assert.equal(r.net, 450);
    assert.match(r.message, /Test-Growth: <reason>/);
    const cli = spawnSync(process.execPath, [SCRIPT, "--base", "main"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(cli.status, 1);
  });

  // An agent wrote its own trailer and the cap passed (kit-research
  // review-loop-scope-creep-vs-kit, G4). A reason now counts only when a listed key signed it, and
  // this fixture has no .github/kit-human-signers: test-growth-signed.test.ts covers signed commits.
  it("ignores an unsigned Test-Growth trailer, says so, and says how to sign one", async () => {
    const { checkTestGrowth } = await lib();
    branch("big-ok", "add tests\n\nTest-Growth: new parser needs a fixture per grammar rule", {
      "src/c.test.ts": lines(450),
    });
    const sha = git(repo, "rev-parse", "HEAD").slice(0, 12);
    const r = checkTestGrowth({ cwd: repo, base: "main" });
    assert.equal(r.ok, false);
    assert.deepEqual(r.reasons, []);
    assert.match(
      r.message,
      new RegExp(
        `found a Test-Growth reason in ${sha}, but it is not signed by a key in ` +
          "\\.github/kit-human-signers, so it does not count",
      ),
    );
    assert.match(r.message, /kit-human-signers on main lists no key, so no reason counts/);
    assert.match(r.message, /commit -S --allow-empty -m "Test-Growth: <reason>"/);
    const cli = spawnSync(process.execPath, [SCRIPT, "--base", "main"], {
      cwd: repo,
      encoding: "utf8",
    });
    assert.equal(cli.status, 1);
  });

  it("counts deleted test lines against added ones", async () => {
    const { netTestLines } = await lib();
    assert.equal(
      netTestLines(
        "500\t0\tsrc/x.test.ts\n0\t200\tsrc/y.test.ts\n-\t-\tsrc/z.test.ts\n9\t0\tsrc/x.ts",
      ),
      300,
    );
  });

  it("is a step of scripts/prepush.mjs and a CI job", () => {
    assert.match(readFileSync(join(root, "scripts", "prepush.mjs"), "utf8"), /"test-growth"/);
    const ci = readFileSync(join(root, ".github", "workflows", "ci.yml"), "utf8");
    assert.match(ci, /node scripts\/test-growth\.mjs/);
  });
});

// The cap counted only src/**/*.test.ts and missed the packages/** tests and a Python test
// (kit-research review-loop-scope-creep-vs-kit, G3). "A test file" is defined here without the
// script's pattern: a tracked code file that imports a test framework. Every one must be counted.
describe("test-growth cap scope (kit's own tree)", () => {
  const FRAMEWORK =
    /from ["'](?:node:test|vitest|@jest\/globals|bun:test)["']|require\(["']node:test["']\)|^\s*import (?:pytest|unittest)\b/m;
  const CODE = /\.(?:[cm]?[jt]sx?|py|go)$/;
  // Not tests: it writes a test file for a new plugin from a template string.
  const NOT_TESTS = new Set(["src/create-plugin.ts"]);

  it("counts every tracked file that uses a test framework", async () => {
    const { isTestFile } = (await import(pathToFileURL(SCRIPT).href)) as {
      isTestFile(path: string): boolean;
    };
    const tracked = git(root, "ls-files", "-z").split("\0").filter(Boolean);
    const tests = tracked.filter(
      (f) =>
        CODE.test(f) && !NOT_TESTS.has(f) && FRAMEWORK.test(readFileSync(join(root, f), "utf8")),
    );
    assert.ok(
      tests.some((f) => f.startsWith("packages/")),
      "the packages/** tests are found",
    );
    assert.ok(
      tests.some((f) => f.endsWith(".py")),
      "the Python tests are found",
    );
    assert.deepEqual(
      tests.filter((f) => !isTestFile(f)),
      [],
    );
  });

  it("counts .tsx, .spec, test directories, Go and Python tests; not test tooling", async () => {
    const { isTestFile, TEST_FILE } = (await import(pathToFileURL(SCRIPT).href)) as {
      isTestFile(path: string): boolean;
      TEST_FILE: RegExp;
    };
    for (const p of [
      "src/a.test.ts",
      "src/d/e.test-support.ts",
      "src/Sidebar.browser.test.tsx",
      "packages/kit-plugin-fly/src/mgmt-api.test.ts",
      "src\\win\\a.test.ts",
      "web/a.spec.js",
      "tests/a.ts",
      "app/__tests__/b.jsx",
      "app/x_test.go",
      "tests/test_x.py",
      "scripts/test-semgrep-gate.py",
      "pkg/y_test.py",
    ])
      assert.equal(isTestFile(p), true, p);
    for (const p of ["src/a.ts", "scripts/test-growth.mjs", "src/monkey-test.ts", "src/latest.py"])
      assert.equal(isTestFile(p), false, p);
    assert.ok(TEST_FILE instanceof RegExp);
  });
});
