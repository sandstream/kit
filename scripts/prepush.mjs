#!/usr/bin/env node
// The whole local gate, run before a push. CI runs these in sequence and stops at the first red
// step, so each push used to show one failure at a time. This runs all of them and lists every
// problem at once. Preflight (`tools`, `behind`, `build`) runs sequentially; the independent
// post-build checks then run concurrently and report in deterministic step order.
//
//   node scripts/prepush.mjs [--allow "<check name>"]... [--skip <step>]... [--strict]
//                            [--semgrep-all]
//
// --allow  a `kit review` check that fails for a reason outside the change (an expired login, a
//          worktree without gates). Exact name only. Printed, so it stays visible.
// --skip   one of: tools, behind, build, format, lint, review, tests, coverage, test-growth,
//          semgrep, self-audit, commit-text, pr-text.
// --strict a branch that is behind origin/main, or a Semgrep that is not the CI version, fails
//          instead of warning.
// --semgrep-all  Semgrep over the whole repository, one pack at a time, as CI runs it. Without it
//          Semgrep reads only the changed files.
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { availableParallelism, tmpdir } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  COMMIT_LOG_FORMAT,
  commitsWithSessionUrl,
  failedChecks,
  githubRepo,
  openPrArgs,
  parseArgs,
  parseReviewJson,
  pinnedSemgrepVersion,
  prTextVerdict,
  runBounded,
  selfAuditErrors,
  semgrepIgnored,
  semgrepPacks,
  semgrepVersionFrom,
  failingTests,
  surfaceFailureHints,
  testsToRun,
  untestedFiles,
  versionMismatches,
} from "./prepush-lib.mjs";
import { checkTestGrowth } from "./test-growth.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const opts = parseArgs(process.argv.slice(2));
const shell = process.platform === "win32";
const concurrency = Math.max(2, availableParallelism());

function run(cmd, args) {
  const r = spawnSync(cmd, args, {
    cwd: root,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    shell,
  });
  return {
    ok: r.status === 0,
    out: `${r.stdout ?? ""}${r.stderr ?? ""}`,
    stdout: r.stdout ?? "",
    status: r.status,
  };
}

function spawnBuffered(cmd, args, options) {
  return new Promise((done) => {
    const child = spawn(cmd, args, options);
    const outChunks = [];
    const stdoutChunks = [];
    child.stdout.on("data", (d) => {
      outChunks.push(d);
      stdoutChunks.push(d);
    });
    child.stderr.on("data", (d) => outChunks.push(d));
    child.on("error", (err) => {
      done({ ok: false, out: String(err), stdout: "", status: null });
    });
    child.on("close", (code) => {
      done({
        ok: code === 0,
        out: Buffer.concat(outChunks).toString("utf8"),
        stdout: Buffer.concat(stdoutChunks).toString("utf8"),
        status: code,
      });
    });
  });
}

function runAsync(cmd, args, extraEnv) {
  const env = extraEnv ? { ...process.env, ...extraEnv } : process.env;
  return spawnBuffered(cmd, args, { cwd: root, env, shell });
}

// git without a shell: on Windows `cmd` would read the `%h%` in a log format as a variable.
function gitAsync(args) {
  return spawnBuffered("git", args, { cwd: root });
}

const tail = (text, n = 25) => text.trim().split("\n").slice(-n).join("\n");
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

function installedVersion(name) {
  try {
    return readJson(join(root, "node_modules", name, "package.json")).version;
  } catch {
    return undefined;
  }
}

async function tools() {
  const bad = versionMismatches(
    readJson(join(root, "package.json")),
    readJson(join(root, "package-lock.json")),
    installedVersion,
  );
  if (bad.length === 0) return { ok: true };
  const lines = bad.map(
    (b) => `  ${b.name}: installed ${b.installed ?? "none"}, lockfile ${b.locked}`,
  );
  return { ok: false, detail: `${lines.join("\n")}\n  fix: npm ci --ignore-scripts` };
}

async function behind() {
  run("git", ["fetch", "origin", "main", "--quiet"]);
  const n = Number(run("git", ["rev-list", "--count", "HEAD..origin/main"]).out.trim());
  if (!(n > 0)) return { ok: true };
  const detail = `  ${n} commit(s) behind origin/main: merge main and rerun, CI tests the merge`;
  return opts.strict ? { ok: false, detail } : { ok: true, warn: detail };
}

async function review() {
  const r = await runAsync(process.execPath, ["dist/cli.js", "review", "--enforce", "--json"]);
  const report = parseReviewJson(r.stdout);
  if (!report)
    return { ok: false, detail: `  could not read the review report\n${tail(r.out, 8)}` };
  const bad = failedChecks(report, opts.allow);
  const known = opts.allow.length > 0 ? `  allowed by you: ${opts.allow.join(", ")}\n` : "";
  if (bad.length === 0) return { ok: true, warn: known.trimEnd() || undefined };
  const lines = bad.map((f) => `  [${f.stage}] ${f.name}: ${f.detail}`.slice(0, 220));
  return { ok: false, detail: `${known}${lines.join("\n")}` };
}

async function changedFiles() {
  const base = (await gitAsync(["merge-base", "HEAD", "origin/main"])).stdout.trim() || "HEAD";
  const [diffRun, freshRun] = await Promise.all([
    gitAsync(["diff", "--name-only", base]),
    gitAsync(["ls-files", "--others", "--exclude-standard"]),
  ]);
  return [
    ...new Set(
      [...diffRun.stdout.split("\n"), ...freshRun.stdout.split("\n")]
        .map((f) => f.trim())
        .filter(Boolean),
    ),
  ];
}

// The changed files' own tests, the tests of lists that follow the tree (LIST_TESTS in
// prepush-lib.mjs), and the command-surface snapshot tests a changed file feeds
// (SURFACE_SNAPSHOT_TESTS): #1652 changed the surface and none of those tests.
async function tests() {
  const changed = await changedFiles();
  const files = testsToRun(changed, (p) => existsSync(join(root, p)));
  if (files.length === 0) return { ok: true, warn: "  no changed source file has a compiled test" };
  // As scripts/test.mjs does: no real `mise` a test reaches may read this machine's global mise
  // config, where an npm: tool at "latest" made mise recurse through its own npm shim. And no
  // machine state: a `kit scan` under test waited 30 s for this gate's own Semgrep lock.
  const r = await runAsync(process.execPath, ["--test", "--test-reporter=tap", ...files], {
    MISE_GLOBAL_CONFIG_FILE: join(tmpdir(), "kit-test-no-global-mise-config.toml"),
    KIT_TOOL_CURRENCY: "off",
    KIT_HEAVY_SCAN_LOCK: "off",
    KIT_HISTORY_SCAN: "off",
  });
  if (r.ok) return { ok: true, warn: `  ${files.length} test file(s)` };
  const hints = surfaceFailureHints(changed, r.out);
  return { ok: false, detail: [...hints, failingTests(r.out) || tail(r.out)].join("\n") };
}

// CI's "Test-coverage gate": a new source file with no test fails. `kit review` does not run it.
async function coverage() {
  const r = await runAsync(process.execPath, [
    "dist/cli.js",
    "check",
    "--category",
    "tests",
    "--enforce-tests",
  ]);
  if (r.ok) return { ok: true };
  const files = untestedFiles(r.out);
  const detail =
    files.length > 0 ? files.map((f) => `  untested: ${f}`).join("\n") : tail(r.out, 12);
  return { ok: false, detail };
}

// CI's test-growth cap (.github/workflows/ci.yml): over 400 net new test lines needs a
// `Test-Growth: <reason>` commit trailer.
async function testGrowth() {
  try {
    const r = checkTestGrowth({ cwd: root });
    return r.ok ? { ok: true, warn: `  ${r.message}` } : { ok: false, detail: `  ${r.message}` };
  } catch (err) {
    return { ok: false, detail: `  could not diff against origin/main: ${err.message}` };
  }
}

// CI's Semgrep scan, with the version and the rule packs the workflow names. Another Semgrep version
// parses source differently (a variable named `using` parsed locally and failed in CI), so a
// different version is not a substitute: it skips with a warning, and --strict makes it a failure.
// No token reaches the scan, as in scripts/run-semgrep.py.
const NO_TOKENS = { SEMGREP_APP_TOKEN: "", GH_TOKEN: "", GITHUB_TOKEN: "" };

// Files Semgrep reads; a change to anything else needs no local Semgrep run.
const SEMGREP_TARGET = /\.(?:[cm]?[jt]sx?|py|ya?ml|sh|json)$|(?:^|\/)Dockerfile[^/]*$/;

// Run a heavy scanner under kit's machine-wide lock (src/heavy-scan-lock.ts), when it is built.
async function heavy(label, fn) {
  const lock = join(root, "dist", "heavy-scan-lock.js");
  if (!existsSync(lock)) return fn();
  const { withHeavyScanLock } = await import(pathToFileURL(lock).href);
  return withHeavyScanLock(label, fn);
}

// Semgrep over the changed files only, with every CI pack in one run and two worker processes.
// The parallel run of every pack over the whole repository, in several sessions at once, held
// semgrep-core at 700 % CPU. CI still scans the whole repository on every pull request, and
// --semgrep-all scans it here, one pack at a time.
async function semgrepChanged(packs, have) {
  const ignorePath = join(root, ".semgrepignore");
  const ignore = existsSync(ignorePath) ? readFileSync(ignorePath, "utf8") : "";
  const targets = (await changedFiles()).filter(
    (f) => SEMGREP_TARGET.test(f) && !semgrepIgnored(f, ignore) && existsSync(join(root, f)),
  );
  if (targets.length === 0) {
    return { ok: true, warn: "  no changed file Semgrep reads; CI scans the whole repository" };
  }
  const configs = packs.flatMap((pack) => ["--config", pack]);
  const args = ["scan", "--json", "--metrics=off", "--jobs", "2", ...configs, "--", ...targets];
  const r = await heavy("semgrep (prepush)", () => runAsync("semgrep", args, NO_TOKENS));
  let out;
  try {
    out = JSON.parse(r.stdout);
  } catch {
    return { ok: false, detail: `  Semgrep output is not JSON\n${tail(r.out, 12)}` };
  }
  const results = Array.isArray(out.results) ? out.results : [];
  const errors = Array.isArray(out.errors) ? out.errors : [];
  if (results.length || errors.length) {
    const lines = [
      ...results.map((x) => `  ${x.path}:${x.start?.line} ${x.check_id}`),
      ...errors.map((e) => `  error: ${String(e.message ?? e.type).slice(0, 160)}`),
    ];
    return { ok: false, detail: lines.slice(0, 20).join("\n") };
  }
  const scope = `${targets.length} changed file(s); CI scans the whole repository, --semgrep-all here`;
  return { ok: true, warn: `  semgrep ${have}, ${packs.length} packs, ${scope}` };
}

async function semgrep() {
  const workflow = readFileSync(join(root, ".github", "workflows", "security.yml"), "utf8");
  const pinned = pinnedSemgrepVersion(workflow);
  const packs = semgrepPacks(workflow);
  if (!pinned || packs.length === 0) {
    return {
      ok: false,
      detail: "  could not read the Semgrep version and packs from .github/workflows/security.yml",
    };
  }
  const have = semgrepVersionFrom((await runAsync("semgrep", ["--version"])).out);
  if (have !== pinned) {
    const detail = `  semgrep ${have ?? "not found"}, CI uses ${pinned}: not run. Install ${pinned} in a virtual environment and put it on PATH`;
    return opts.strict ? { ok: false, detail } : { ok: true, notRun: true, warn: detail };
  }
  if (!opts.semgrepAll) return semgrepChanged(packs, have);
  const python = process.platform === "win32" ? "python" : "python3";
  for (const pack of packs) {
    const r = await heavy(`semgrep ${pack} (prepush)`, () =>
      runAsync(python, ["scripts/run-semgrep.py", "--config", pack, "."]),
    );
    if (!r.ok) return { ok: false, detail: `  pack ${pack}\n${tail(r.out, 12)}` };
  }
  return { ok: true, warn: `  semgrep ${have}, ${packs.length} packs, whole repository` };
}

// CI's "kit self-audit" job. It fails on rules `kit review` does not run, such as an export that no
// other file names, and it stopped two pull requests that `kit review` had passed.
async function selfAudit() {
  const r = await runAsync(process.execPath, ["dist/cli.js", "self-audit", "--format=github"]);
  if (r.ok) return { ok: true };
  const errors = selfAuditErrors(r.out);
  const detail = errors.length > 0 ? errors.map((e) => `  ${e}`).join("\n") : tail(r.out, 12);
  return { ok: false, detail };
}

// The branch's own commits, origin/main..HEAD. Commits already on main stay as they are.
async function commitText() {
  const r = await gitAsync(["log", `--format=${COMMIT_LOG_FORMAT}`, "origin/main..HEAD"]);
  if (!r.ok) {
    const warn = "  could not list origin/main..HEAD: the commit messages were not checked";
    return { ok: !opts.strict, notRun: true, warn };
  }
  const hits = commitsWithSessionUrl(r.stdout);
  if (hits.length === 0) return { ok: true };
  return {
    ok: false,
    detail: `  commit(s) ${hits.join(", ")} hold a session URL in the message: reword them before you push (CLAUDE.md, Public artifacts)`,
  };
}

// REST, not `gh pr view`: GraphQL is refused in agent sessions, and that refusal used to read as
// "no open PR" and pass.
async function prText() {
  const [remoteRun, branchRun] = await Promise.all([
    gitAsync(["remote", "get-url", "origin"]),
    gitAsync(["rev-parse", "--abbrev-ref", "HEAD"]),
  ]);
  const repo = githubRepo(remoteRun.stdout);
  const branch = branchRun.stdout.trim();
  const lookup =
    repo && branch && branch !== "HEAD"
      ? await runAsync("gh", openPrArgs(repo, branch))
      : { ok: false, stdout: "" };
  const verdict = prTextVerdict({ ok: lookup.ok, stdout: lookup.stdout });
  return verdict.notRun ? { ...verdict, ok: !opts.strict } : verdict;
}

const npmAsync = (script) => async () => {
  const r = await runAsync("npm", ["run", script]);
  return r.ok ? { ok: true } : { ok: false, detail: tail(r.out) };
};

const preflightSteps = [
  ["tools", "installed tools match package-lock.json", tools],
  ["behind", "branch is current with origin/main", behind],
  ["build", "build", npmAsync("build")],
];

const postBuildSteps = [
  ["format", "format check", npmAsync("format:check")],
  ["lint", "lint", npmAsync("lint")],
  ["review", "kit review --enforce (all stages)", review],
  ["tests", "tests of the changed files and of the lists that follow the tree", tests],
  ["coverage", "every new source file has a test (CI coverage gate)", coverage],
  ["test-growth", "net new test lines within the cap, or a stated reason", testGrowth],
  ["self-audit", "kit self-audit (CI's self-audit job)", selfAudit],
  ["semgrep", "Semgrep at the CI version and packs", semgrep],
  ["commit-text", "commit messages on the branch have no session URL", commitText],
  ["pr-text", "PR text has no session URL", prText],
];

function executeEntry([key, label, step]) {
  if (opts.skip.includes(key)) return Promise.resolve({ key, label, skipped: true });
  return step().then((r) => ({ key, label, skipped: false, r }));
}

let failed = 0;
let notRun = 0;

function printEntry(entry) {
  if (entry.skipped) {
    console.log(`- ${entry.label} (skipped)`);
    return;
  }
  const { r } = entry;
  // A step that could not run is not a pass: it shows "!" and is counted in the summary.
  console.log(`${r.notRun ? "!" : r.ok ? "✓" : "✗"} ${entry.label}`);
  if (r.notRun) notRun++;
  if (r.warn) console.log(r.warn);
  if (!r.ok) {
    failed++;
    if (r.detail) console.log(r.detail);
  }
}

for (const entry of preflightSteps) printEntry(await executeEntry(entry));
const postResults = await runBounded(
  postBuildSteps.map((entry) => () => executeEntry(entry)),
  concurrency,
);
for (const result of postResults) printEntry(result);

const unrun = notRun > 0 ? ` (${notRun} step(s) did not run: see the lines marked !)` : "";
console.log(
  failed === 0
    ? `\nready to push${unrun}`
    : `\n${failed} step(s) failed: fix them before you push${unrun}`,
);
process.exit(failed === 0 ? 0 : 1);
