import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

interface Lib {
  versionMismatches(
    pkg: Record<string, Record<string, string> | undefined>,
    lock: { packages?: Record<string, { version?: string }> },
    installed: (name: string) => string | undefined,
  ): { name: string; installed: string | undefined; locked: string }[];
  testsForChanged(changed: string[], exists: (path: string) => boolean): string[];
  testsToRun(changed: string[], exists: (path: string) => boolean): string[];
  LIST_TESTS: string[];
  COMMAND_SURFACE: string[];
  SURFACE_SNAPSHOT_TESTS: { test: string; inputs?: string[]; fix?: string }[];
  surfaceFailureHints(changed: string[], output: string): string[];
  failingTests(tap: string): string;
  failedChecks(
    report: {
      stages?: { stage: string; findings?: { name: string; status: string; detail?: string }[] }[];
    },
    allow: string[],
  ): { stage: string; name: string; detail: string }[];
  parseArgs(argv: string[]): {
    allow: string[];
    strict: boolean;
    skip: string[];
    semgrepAll: boolean;
  };
  sessionUrlIn(text: string): boolean;
  COMMIT_LOG_FORMAT: string;
  commitsWithSessionUrl(log: string): string[];
  githubRepo(remoteUrl: string): { owner: string; repo: string } | undefined;
  openPrArgs(repo: { owner: string; repo: string }, branch: string): string[];
  prTextVerdict(lookup: { ok: boolean; stdout: string }): {
    ok?: boolean;
    notRun?: boolean;
    warn?: string;
    detail?: string;
  };
  parseReviewJson(text: string): { stages?: unknown[] } | undefined;
  pinnedSemgrepVersion(workflow: string): string | undefined;
  semgrepPacks(workflow: string): string[];
  semgrepIgnored(path: string, ignoreText: string): boolean;
  semgrepVersionFrom(output: string): string | undefined;
  untestedFiles(output: string): string[];
  selfAuditErrors(output: string): string[];
  runBounded<T>(tasks: readonly (() => Promise<T>)[], limit: number): Promise<T[]>;
}

async function lib(): Promise<Lib> {
  return (await import(pathToFileURL(join(root, "scripts", "prepush-lib.mjs")).href)) as Lib;
}

describe("versionMismatches", () => {
  const lock = {
    packages: {
      "node_modules/prettier": { version: "3.9.10" },
      "node_modules/zod": { version: "4.1.0" },
    },
  };

  it("reports a tool whose installed version differs from the lockfile", async () => {
    const { versionMismatches } = await lib();
    const got = versionMismatches(
      { devDependencies: { prettier: "3.9.10" }, dependencies: { zod: "4.1.0" } },
      lock,
      (name) => ({ prettier: "3.8.4", zod: "4.1.0" })[name],
    );
    assert.deepEqual(got, [{ name: "prettier", installed: "3.8.4", locked: "3.9.10" }]);
  });

  it("reports a declared package that is not installed", async () => {
    const { versionMismatches } = await lib();
    const got = versionMismatches({ dependencies: { zod: "4.1.0" } }, lock, () => undefined);
    assert.deepEqual(got, [{ name: "zod", installed: undefined, locked: "4.1.0" }]);
  });

  it("is quiet when everything matches, and ignores packages the lockfile does not hold", async () => {
    const { versionMismatches } = await lib();
    const got = versionMismatches(
      { devDependencies: { prettier: "3.9.10", local: "file:../x" } },
      lock,
      (name) => (name === "prettier" ? "3.9.10" : undefined),
    );
    assert.deepEqual(got, []);
  });
});

describe("testsForChanged", () => {
  const exists = (p: string) =>
    [
      "dist/a.test.js",
      "dist/utils/b.test.js",
      "packages/kit-plugin-fly/dist/index.test.js",
    ].includes(p);

  it("maps workspace package sources and tests to their compiled test files", async () => {
    const { testsForChanged } = await lib();
    assert.deepEqual(
      testsForChanged(
        ["packages/kit-plugin-fly/src/index.ts", "packages/kit-plugin-fly/src/index.test.ts"],
        exists,
      ),
      ["packages/kit-plugin-fly/dist/index.test.js"],
    );
  });

  it("maps a changed source file to its compiled test, when there is one", async () => {
    const { testsForChanged } = await lib();
    assert.deepEqual(testsForChanged(["src/a.ts", "src/utils/b.ts", "src/c.ts"], exists), [
      "dist/a.test.js",
      "dist/utils/b.test.js",
    ]);
  });

  it("runs a changed test file itself, once", async () => {
    const { testsForChanged } = await lib();
    assert.deepEqual(testsForChanged(["src/a.ts", "src/a.test.ts"], exists), ["dist/a.test.js"]);
  });

  it("ignores files outside src, and test-support files", async () => {
    const { testsForChanged } = await lib();
    assert.deepEqual(
      testsForChanged(["README.md", "scripts/x.mjs", "src/a.test-support.ts"], exists),
      [],
    );
  });
});

// #1652 added `kit insight wait` and changed no test, so the changed-file mapping ran none of the
// three snapshot tests that read the command surface; main went red until #1654.
describe("testsForChanged runs the command-surface snapshot tests a change feeds", () => {
  const all = () => true;
  const surface = [
    "dist/subcommand-help.test.js",
    "dist/opencli.test.js",
    "dist/public-surface.test.js",
  ];

  it("runs them for a docs/COMMANDS.md row alone", async () => {
    const { testsForChanged } = await lib();
    for (const page of ["docs/COMMANDS.md", "docs/COMMANDS_MEMORY.md"]) {
      const run = testsForChanged([page], all);
      const readers = ["dist/docs-verbs.test.js", "dist/triage-help-coverage.test.js"];
      for (const test of [...surface, ...readers])
        assert.ok(run.includes(test), `${page}: ${test}`);
    }
  });

  it("runs them for #1652's files, beside the changed source's own test", async () => {
    const { testsForChanged } = await lib();
    const run = testsForChanged(["src/commands/insight.ts", "src/cli.ts", "docs/COMMANDS.md"], all);
    assert.equal(run[0], "dist/commands/insight.test.js");
    for (const test of surface) assert.ok(run.includes(test), test);
    assert.equal(new Set(run).size, run.length);
  });

  it("runs a snapshot test for its own inputs only, and none for an unrelated file", async () => {
    const { testsForChanged } = await lib();
    assert.deepEqual(testsForChanged(["package.json"], all), ["dist/opencli.test.js"]);
    assert.deepEqual(testsForChanged(["packages/adapter-sdk/package.json"], all), [
      "dist/public-surface.test.js",
    ]);
    assert.deepEqual(testsForChanged(["README.md", "docs/RELEASING.md"], all), []);
  });

  it("names only tests, inputs and regenerate scripts that exist", async () => {
    const { COMMAND_SURFACE, SURFACE_SNAPSHOT_TESTS } = await lib();
    const paths = [
      ...COMMAND_SURFACE,
      ...SURFACE_SNAPSHOT_TESTS.flatMap((e) => [e.test, ...(e.inputs ?? [])]),
      ...SURFACE_SNAPSHOT_TESTS.flatMap((e) =>
        [...(e.fix ?? "").matchAll(/node (scripts\/\S+\.mjs)/g)].map((m) => m[1]!),
      ),
    ];
    const docs = readdirSync(join(root, "docs")).map((name) => `docs/${name}`);
    const found = (path: string) =>
      path.endsWith("_") ? docs.some((d) => d.startsWith(path)) : existsSync(join(root, path));
    for (const path of paths) assert.ok(found(path), path);
  });
});

describe("testsToRun", () => {
  it("adds the list tests to every run, once, and each of them exists", async () => {
    const { testsToRun, LIST_TESTS } = await lib();
    const lists = LIST_TESTS.map((t) => t.replace(/^src/, "dist").replace(/ts$/, "js"));
    assert.deepEqual(
      testsToRun(["README.md"], () => true),
      lists,
    );
    const run = testsToRun(["src/areas.ts", "src/a.ts"], () => true);
    assert.deepEqual(run.slice(0, 2), ["dist/areas.test.js", "dist/a.test.js"]);
    assert.equal(new Set(run).size, run.length);
    for (const test of LIST_TESTS) assert.ok(existsSync(join(root, test)), test);
    assert.match(
      readFileSync(join(root, "scripts", "prepush.mjs"), "utf8"),
      /testsToRun\(changed,/,
    );
  });
});

describe("surfaceFailureHints", () => {
  const changed = ["src/cli.ts"];

  it("names the regenerate command of a stale contract, from TAP or spec output", async () => {
    const { surfaceFailureHints } = await lib();
    const tap = "not ok 1 - regenerates\n  location: '/w/kit/dist/opencli.test.js:35:3'\n";
    assert.deepEqual(surfaceFailureHints(changed, tap), [
      "  src/opencli.test.ts: contracts/kit.opencli.json is stale: regenerate with `npm run build && node scripts/gen-opencli.mjs`",
    ]);
    const spec = "test at C:\\w\\kit\\dist\\public-surface.test.js:21:3\n";
    assert.match(surfaceFailureHints(changed, spec).join(""), /gen-public-surface\.mjs/);
  });

  it("says nothing for a pass, for another test's failure, or for a test the change did not run", async () => {
    const { surfaceFailureHints } = await lib();
    assert.deepEqual(surfaceFailureHints(changed, "ok 1 - opencli.test.js passes\n"), []);
    assert.deepEqual(surfaceFailureHints(changed, "location: '/w/dist/x-opencli.test.js:1:1'"), []);
    assert.deepEqual(surfaceFailureHints(["README.md"], "/w/dist/opencli.test.js:35:3"), []);
  });
});

describe("failingTests", () => {
  it("names a failure that stands far above the end of the run, with its own error", async () => {
    const { failingTests } = await lib();
    const failed = [
      "    not ok 2 - the inner test",
      "      ---",
      "      error: 'expected 1, got 2'",
      "      ...",
      "not ok 1 - the suite",
      "  ---",
      "  error: '1 subtest failed'",
      "  ...",
    ];
    const passed = Array.from({ length: 60 }, (_, i) => `ok ${i + 2} - passes ${i}`);
    const tap = [...failed, ...passed, "# pass 60", "# fail 1"].join("\n");
    assert.equal(failingTests(tap), "  the suite\n    expected 1, got 2");
    assert.equal(failingTests(passed.join("\n")), "");
  });

  it("names a test that timed out", async () => {
    const { failingTests } = await lib();
    const tap = "not ok 1 - slow\n  ---\n  failureType: 'testTimeoutFailure'\n  ...\n";
    assert.equal(failingTests(tap), "  slow (timed out)");
  });
});

describe("failedChecks", () => {
  const report = {
    stages: [
      {
        stage: "check",
        findings: [
          { name: "infisical", status: "fail", detail: "session expired" },
          { name: "enforcement gate liveness", status: "fail", detail: "worktree" },
          { name: "secrets scan", status: "pass" },
        ],
      },
      { stage: "standards", findings: [{ name: "file size (scc)", status: "warn" }] },
    ],
  };

  it("lists every failing finding with its stage", async () => {
    const { failedChecks } = await lib();
    assert.deepEqual(
      failedChecks(report, []).map((f) => [f.stage, f.name]),
      [
        ["check", "infisical"],
        ["check", "enforcement gate liveness"],
      ],
    );
  });

  it("leaves out only the checks that were named as known, never by pattern", async () => {
    const { failedChecks } = await lib();
    const got = failedChecks(report, ["enforcement gate liveness"]).map((f) => f.name);
    assert.deepEqual(got, ["infisical"]);
    assert.equal(failedChecks(report, ["enforcement"]).length, 2);
  });

  it("does not count a warning as a failure", async () => {
    const { failedChecks } = await lib();
    assert.equal(
      failedChecks(report, []).some((f) => f.stage === "standards"),
      false,
    );
  });
});

describe("parseArgs and sessionUrlIn", () => {
  it("reads repeated --allow, --skip and --strict", async () => {
    const { parseArgs } = await lib();
    const got = parseArgs([
      "--allow",
      "infisical",
      "--allow",
      "x y",
      "--strict",
      "--skip",
      "tests",
    ]);
    assert.deepEqual(got, {
      allow: ["infisical", "x y"],
      strict: true,
      skip: ["tests"],
      semgrepAll: false,
    });
    // Semgrep reads the changed files unless the whole repository is asked for.
    assert.equal(parseArgs(["--semgrep-all"]).semgrepAll, true);
  });

  it("finds a session URL in PR text", async () => {
    const { sessionUrlIn } = await lib();
    assert.equal(sessionUrlIn("see https://claude.ai/code/session_" + "01AbCd"), true);
    assert.equal(sessionUrlIn("https://claude.com/claude-code"), false);
  });
});

describe("parseReviewJson", () => {
  it("reads the report when a banner comes before it and a warning after it", async () => {
    const { parseReviewJson } = await lib();
    const text = '[kit] note\n{"ok":false,"stages":[]}\n(node) ExperimentalWarning: SQLite';
    assert.deepEqual(parseReviewJson(text), { ok: false, stages: [] });
  });

  it("returns nothing for text that holds no report", async () => {
    const { parseReviewJson } = await lib();
    assert.equal(parseReviewJson("no json here"), undefined);
    assert.equal(parseReviewJson("{ broken"), undefined);
  });
});

const WORKFLOW = `
      - run: pipx install semgrep==1.183.0
      - name: Semgrep (application code only)
        run: |
          set -e
          for config in p/security-audit p/owasp-top-ten p/typescript p/nodejs; do
            python3 scripts/run-semgrep.py --config "$config" .
          done
`;

// The changed-file Semgrep step passed `.github/workflows/security.yml` as an explicit target, which
// Semgrep scans even though `.semgrepignore` lists `.github/`. A GitHub Actions rule then raised an
// internal matching error (1.186.0 and 1.187.0 alike) on a file CI never scans (kit#1524).
describe("the changed-file Semgrep step skips what .semgrepignore skips", () => {
  it("skips every path the repository's own .semgrepignore covers, and nothing else", async () => {
    const { semgrepIgnored } = await lib();
    const ignore = readFileSync(join(root, ".semgrepignore"), "utf8");
    for (const path of [
      ".github/workflows/security.yml",
      "dist/cli.js",
      "packages/a/node_modules/x/index.js",
      "src/check.test.ts",
      "vendor/app.min.js",
      "terraform/main.tf",
    ]) {
      assert.equal(semgrepIgnored(path, ignore), true, path);
    }
    for (const path of ["src/check.ts", "scripts/prepush.mjs", "contracts/upstream-watch.json"]) {
      assert.equal(semgrepIgnored(path, ignore), false, path);
    }
  });

  it("reads gitignore forms: dir/, a name, a glob, an anchored path; skips comments and !", async () => {
    const { semgrepIgnored } = await lib();
    const ignore = "# comment\n\nbuild/\nsecrets.json\n*.gen.ts\n/docs/api\n!keep.ts\n";
    assert.equal(semgrepIgnored("a/build/x.js", ignore), true);
    assert.equal(semgrepIgnored("build", ignore), false, "build/ names a directory only");
    assert.equal(semgrepIgnored("cfg/secrets.json", ignore), true);
    assert.equal(semgrepIgnored("src/types.gen.ts", ignore), true);
    assert.equal(semgrepIgnored("docs/api/index.json", ignore), true);
    assert.equal(
      semgrepIgnored("site/docs/api/index.json", ignore),
      false,
      "/docs/api is anchored",
    );
    assert.equal(semgrepIgnored("keep.ts", ignore), false);
    assert.equal(semgrepIgnored("src/gen.ts", ignore), false);
  });

  it("is applied to the targets of the changed-file run", () => {
    const script = readFileSync(join(root, "scripts", "prepush.mjs"), "utf8");
    assert.match(script, /!semgrepIgnored\(f, ignore\)/);
  });
});

describe("the Semgrep step follows the workflow", () => {
  it("reads the pinned version from the workflow", async () => {
    const { pinnedSemgrepVersion } = await lib();
    assert.equal(pinnedSemgrepVersion(WORKFLOW), "1.183.0");
    assert.equal(pinnedSemgrepVersion("no pin here"), undefined);
  });

  it("reads the rule packs from the loop in the workflow", async () => {
    const { semgrepPacks } = await lib();
    assert.deepEqual(semgrepPacks(WORKFLOW), [
      "p/security-audit",
      "p/owasp-top-ten",
      "p/typescript",
      "p/nodejs",
    ]);
    assert.deepEqual(semgrepPacks("nothing"), []);
  });

  it("takes the version from the last version line, after an update banner", async () => {
    const { semgrepVersionFrom } = await lib();
    const out =
      "A new version of Semgrep is available. See https://semgrep.dev/docs/upgrading\n1.167.0\n";
    assert.equal(semgrepVersionFrom(out), "1.167.0");
    assert.equal(semgrepVersionFrom("command not found"), undefined);
  });
});

describe("untestedFiles", () => {
  it("lists the files under the unit-test coverage row, ignoring colour codes", async () => {
    const { untestedFiles } = await lib();
    const out = [
      "Tests",
      "  \u001b[31m✗\u001b[0m unit-test coverage  \u001b[2m1 new untested file(s) (76 total)\u001b[0m",
      "      \u001b[2m- src/check-exposure-set.ts\u001b[0m",
      "      \u001b[2m- src/other.ts\u001b[0m",
      "no checks applied here",
    ].join("\n");
    assert.deepEqual(untestedFiles(out), ["src/check-exposure-set.ts", "src/other.ts"]);
  });

  it("returns nothing when the row passes", async () => {
    const { untestedFiles } = await lib();
    assert.deepEqual(untestedFiles("  ! unit-test coverage  75 pre-existing untested file(s)"), []);
  });
});

describe("selfAuditErrors", () => {
  it("returns the failing rules from `kit self-audit --format=github`, without the prefix", async () => {
    const { selfAuditErrors } = await lib();
    const out = [
      "::warning::self-audit/unwired-code: 118 exported functions with no production call site",
      "::error::self-audit/unreferenced-export/unreferenced exports: marksFor is exported and no other file names it [src/exploit-intel.ts:349]",
      "kit self-audit: 20 passed, 1 failed, 0 warnings, 227 advisories",
      "::error::self-audit/R1-fail-open-ci: a step swallows its failure",
    ].join("\n");
    assert.deepEqual(selfAuditErrors(out), [
      "self-audit/unreferenced-export/unreferenced exports: marksFor is exported and no other file names it [src/exploit-intel.ts:349]",
      "self-audit/R1-fail-open-ci: a step swallows its failure",
    ]);
  });

  it("returns nothing for a clean run", async () => {
    const { selfAuditErrors } = await lib();
    assert.deepEqual(selfAuditErrors("19 rules, 0 fail, 0 warn, 228 advisory\n"), []);
    assert.deepEqual(selfAuditErrors(""), []);
  });
});

describe("session URLs in commit messages and the REST PR lookup", () => {
  const SESSION = "https://claude.ai/code/session_" + "01AbCd";

  it("names the branch commits whose message holds a session URL", async () => {
    const { commitsWithSessionUrl, COMMIT_LOG_FORMAT } = await lib();
    assert.equal(COMMIT_LOG_FORMAT, "%h%x00%B%x1e");
    const log =
      "abc1234\0fix: a\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n\x1e\n" +
      `def5678\0feat: b\n\nClaude-Session: ${SESSION}\n\x1e\n`;
    assert.deepEqual(commitsWithSessionUrl(log), ["def5678"]);
    assert.deepEqual(commitsWithSessionUrl(""), []);
  });

  it("reads owner/repo from https, ssh and proxy remotes, and asks REST for the branch's PRs", async () => {
    const { githubRepo, openPrArgs } = await lib();
    const want = { owner: "sandstream", repo: "kit" };
    assert.deepEqual(githubRepo("https://github.com/sandstream/kit.git\n"), want);
    assert.deepEqual(githubRepo("git@github.com:sandstream/kit.git"), want);
    assert.deepEqual(githubRepo("http://proxy@127.0.0.1:9/git/sandstream/kit"), want);
    const args = openPrArgs(want, "claude/x");
    assert.deepEqual(args.slice(0, 4), ["api", "-X", "GET", "repos/sandstream/kit/pulls"]);
    assert.ok(args.includes("head=sandstream:claude/x"));
    assert.ok(!args.some((a) => a.includes("&")), "no & for a Windows shell to split on");
  });

  it("reports a failed lookup as not run, never as a pass", async () => {
    const { prTextVerdict } = await lib();
    for (const lookup of [
      { ok: false, stdout: "" },
      { ok: true, stdout: "GraphQL: refused" },
      { ok: true, stdout: '{"message":"Not Found"}' },
    ]) {
      const v = prTextVerdict(lookup);
      assert.equal(v.notRun, true, lookup.stdout);
      assert.notEqual(v.ok, true, lookup.stdout);
    }
  });

  it("passes no PR or a clean PR, and fails a session URL in the title or body", async () => {
    const { prTextVerdict } = await lib();
    assert.equal(prTextVerdict({ ok: true, stdout: "[]" }).ok, true);
    const clean = JSON.stringify([{ title: "fix", body: "Generated with Claude Code" }]);
    assert.equal(prTextVerdict({ ok: true, stdout: clean }).ok, true);
    const dirty = JSON.stringify([{ title: "fix", body: `x\n${SESSION}` }]);
    assert.equal(prTextVerdict({ ok: true, stdout: dirty }).ok, false);
    const nullBody = JSON.stringify([{ title: `t ${SESSION}`, body: null }]);
    assert.equal(prTextVerdict({ ok: true, stdout: nullBody }).ok, false);
  });
});

// scripts/prepush.mjs said the test-growth cap ran in pr-hygiene.yml after it moved to ci.yml
// (kit-research review-loop-scope-creep-vs-kit, G5). A comment that names a workflow is a pointer
// a reader follows, so it is held to the files.
describe("the workflows prepush.mjs names", () => {
  const prepush = readFileSync(join(root, "scripts", "prepush.mjs"), "utf8");
  const workflows = join(root, ".github", "workflows");

  it("exist", () => {
    const named = [...prepush.matchAll(/\.github\/workflows\/([\w.-]+\.ya?ml)/g)].map((m) => m[1]!);
    assert.ok(named.length > 0);
    for (const file of named) assert.ok(existsSync(join(workflows, file)), file);
  });

  it("include the one that runs scripts/test-growth.mjs, beside the test-growth step", () => {
    const runs = readdirSync(workflows).filter((f) =>
      /run: node scripts\/test-growth\.mjs/.test(readFileSync(join(workflows, f), "utf8")),
    );
    assert.deepEqual(runs, ["ci.yml"]);
    const comment = /\/\/ CI's test-growth cap \(\.github\/workflows\/([\w.-]+)\)/.exec(prepush);
    assert.equal(comment?.[1], runs[0]);
  });
});

describe("runBounded", () => {
  it("caps in-flight concurrency and preserves input order when tasks finish out of order", async () => {
    const { runBounded } = await lib();
    let inflight = 0;
    let peak = 0;
    const delays = [30, 5, 20, 1, 10];
    const tasks = delays.map((ms, idx) => async () => {
      inflight++;
      peak = Math.max(peak, inflight);
      await new Promise((r) => setTimeout(r, ms));
      inflight--;
      return `step-${idx}`;
    });
    const results = await runBounded(tasks, 2);
    assert.deepEqual(results, ["step-0", "step-1", "step-2", "step-3", "step-4"]);
    assert.equal(peak, 2);
    assert.deepEqual(await runBounded([], 4), []);
  });
});
