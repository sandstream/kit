// Cross-platform test runner (#43). POSIX inline env-vars (`FOO=1 node …`) don't
// work in Windows cmd/pwsh — they're parsed as a command and fail. So set the env
// here, collect the compiled test files ourselves (no shell-glob dependency, which
// also differs across shells), and invoke `node --test`. No external dep.
import { spawnSync } from "node:child_process";
import { readdirSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { basename, join } from "node:path";
import { availableParallelism, tmpdir } from "node:os";
import { classifyTap, describeFailureKinds, failureReasons } from "./test-failure-kinds.mjs";
import { watchHomeWrapper } from "./test-home-guard.mjs";
import { parseShard, selectShard, weightFrom } from "./test-shard.mjs";

function stripLocalAgentEnv(target) {
  // Keep machine-local agent config directories out of unit/contract tests (e.g. a developer shell
  // exporting CODEX_HOME or CLAUDE_CONFIG_DIR). Tests that exercise those variables set them itself.
  for (const key of ["CODEX_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "CURSOR_CONFIG_DIR"]) {
    delete target[key];
  }
  return target;
}

const env = stripLocalAgentEnv({
  ...process.env,
  KIT_NON_INTERACTIVE: "1",
  KIT_BUMBLEBEE: "0",
  KIT_NO_FAILURE_SIM: "1",
  KIT_NO_UPDATE_CHECK: "1",
  // `kit scan` fetches CISA KEV and FIRST EPSS; tests that exercise it opt back in with a seeded cache.
  KIT_EXPLOIT_INTEL: "0",
  // `kit check` can ask OSV for advisories per dependency (opt in); tests that exercise it pass their own lookup.
  KIT_ADVISORIES: "0",
  // Disable automatic seals for incidental appends.
  KIT_AUDIT_ANCHOR: "0",
  // Keep every real `mise` a test reaches (`mise current`, `mise which`) off this machine's global
  // mise config. A global `"npm:<pkg>" = "latest"` there made mise run `npm view` through its own
  // shim, which recursed until the machine ran out of processes during `npm test`. No such file
  // exists at this path, so mise reads no global config, as on CI.
  MISE_GLOBAL_CONFIG_FILE: join(tmpdir(), "kit-test-no-global-mise-config.toml"),
  // No tool-currency rows from this machine, and no background `kit tools list --latest`.
  KIT_TOOL_CURRENCY: "off",
  // No machine-wide scan lock and no stored history scans from this machine.
  KIT_HEAVY_SCAN_LOCK: "off",
  KIT_HISTORY_SCAN: "off",
  // No `docker` process from a test that runs the whole check. On the Windows runner the Docker CLI
  // used its whole 15 s budget under load, even against a pipe that does not exist, so the row
  // flipped between pass and an incomplete scan, `kit ci` outran its test's timeout, and the
  // killed CLI held the fixture directory (EBUSY). check-docker-ioc.test.ts tests the comparison.
  KIT_DOCKER_IOC: "0",
});

// KIT_TEST_SHARD=2/4 runs the second of four shards. A malformed value stops here, before anything runs.
let shard = null;
try {
  shard = parseShard(process.env.KIT_TEST_SHARD);
} catch (err) {
  console.error(err instanceof Error ? err.message : String(err));
  process.exit(2);
}

if (!existsSync("dist")) {
  console.error("dist/ not found — run `npm run build` first");
  process.exit(1);
}

// Recursively collect compiled .test.js files under dist/ (deterministic; no
// shell/library glob expansion involved).
function collect(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collect(p));
    else if (entry.name.endsWith(".test.js")) out.push(p);
  }
  return out;
}

// The workspace packages compile to `packages/<pkg>/dist/`, which `collect("dist")` never sees.
// Measured: 11 compiled plugin test files, 76 tests — including every `KIT_READ_ONLY=1` refusal
// test the plugin write surfaces have — existed and were never executed by `npm test`, so CI has
// never run them. They pass; nobody was watching. A containment test that does not run is worth
// less than no test, because it reads as coverage.
function collectWorkspaceTests() {
  const out = [];
  if (!existsSync("packages")) return out;
  for (const pkg of readdirSync("packages", { withFileTypes: true })) {
    if (!pkg.isDirectory()) continue;
    const dist = join("packages", pkg.name, "dist");
    if (existsSync(dist)) out.push(...collect(dist));
  }
  return out;
}

const rootTests = collect("dist");
if (rootTests.length === 0) {
  console.error(
    "no root dist/**/*.test.js files found — run `npm run build` before `npm test`; " +
      "a production-only build does not contain the test suite",
  );
  process.exit(1);
}
const allFiles = [...rootTests, ...collectWorkspaceTests()];

// This repo can live in a synced folder (iCloud Drive), where a conflicted file gains a
// ` 2` twin. A twin under dist/ is a STALE compiled test: it runs old assertions against
// new code, so it can fail a correct change or pass a broken one. Refuse to report a
// verdict we can't trust — a clean rebuild deletes them (clean-dist wipes dist/).
// Imported dynamically: it lives in dist/, so the friendly "run npm run build first"
// check above must get to run before this resolves.
const { isSyncDuplicateName } = await import("../dist/utils/sync-duplicate.js");
const stale = allFiles.filter((f) => isSyncDuplicateName(basename(f)));
if (stale.length > 0) {
  console.error(
    `refusing to run: ${stale.length} cloud-sync duplicate test file(s) under dist/ —\n` +
      stale.map((f) => `  ${f}`).join("\n") +
      `\nThese are stale copies of compiled tests; their assertions no longer match src/.` +
      `\nFix: npm run build   (clean-dist removes dist/ first)`,
  );
  process.exit(1);
}

// The stale-copy check above looks at every file, whatever the shard. Then the shard picks its own.
// Measured Windows wall times balance the shards (#675); without the table, size is the fallback.
let weights;
try {
  weights = JSON.parse(readFileSync(join(import.meta.dirname, "test-weights.json"), "utf8"));
} catch {
  weights = null;
}
const files = shard
  ? selectShard(
      allFiles,
      shard,
      weightFrom(weights, (f) => statSync(f).size),
    )
  : allFiles;
if (shard) {
  console.error(
    `[kit] shard ${shard.index}/${shard.total}: ${files.length} of ${allFiles.length} test files`,
  );
}

// A FULL TAP log always lands on disk, in addition to whatever the caller sees on stdout.
//
// Why: a run of this suite reported `# fail 1` and the failing test's NAME was unrecoverable,
// because the invocation was piped through `tail` and everything above the summary was discarded.
// Four re-runs were green, so the flake could not be re-caught, and an intermittent failure with no
// name is the shape that teaches people to re-run until green. The detail must not depend on how the
// caller happened to redirect stdout — so node writes a second, complete report to a file itself.
//
// `--test-reporter`/`--test-reporter-destination` are positional PAIRS: spec to stdout for humans,
// tap to the log for the next time this happens.
// Naming a reporter REPLACES node's default entirely, and that default is adaptive: `spec` when
// stdout is a TTY, `tap` when it is piped. Forcing one would silently change the output contract —
// a `npm test | grep '# fail'` that worked before would stop matching. So the stdout reporter is
// node's own choice, reproduced, and the file reporter is purely additive.
const TAP_LOG = ".kit-test-run.tap";
/** A positive integer from the environment, or `fallback` when unset; a malformed value exits 2. */
function positiveIntEnv(name, fallback, digits) {
  const raw = process.env[name];
  if (raw === undefined || raw === "") return fallback;
  if (!new RegExp(`^[1-9][0-9]{0,${digits - 1}}$`).test(raw)) {
    console.error(`${name} must be a positive integer (got ${JSON.stringify(raw)})`);
    process.exit(2);
  }
  return Number(raw);
}
// Per-file timeout. 180 s catches a hung file on a quiet machine; a CI job that runs more files at
// once than its cores comfortably hold sets KIT_TEST_TIMEOUT_MS so slow is not reported as hung.
const TEST_TIMEOUT_MS = positiveIntEnv("KIT_TEST_TIMEOUT_MS", 180000, 7);
// Test files run in parallel. Measured on GitHub's 4-core runners, one file per core took the Linux
// test step from 408 s to 288 s with every test passing. On the Windows runners the heavy
// memory/PAL tests and cli.test hit the 180 s timeout with four files at once (three of three
// runs), so Windows defaults to the 2 that 768edcb set for exactly that cliff; the Windows workflow
// sets its own concurrency and timeout explicitly. KIT_TEST_CONCURRENCY overrides both defaults.
const TEST_CONCURRENCY = positiveIntEnv(
  "KIT_TEST_CONCURRENCY",
  process.platform === "win32" ? 2 : availableParallelism(),
  3,
);
const stdoutReporter = process.stdout.isTTY ? "spec" : "tap";
// Audit commands can read existing seals when automatic updates are disabled.
const anchorDir = mkdtempSync(join(tmpdir(), "kit-test-anchors-"));
const homeChanged = watchHomeWrapper();
let result;
try {
  result = spawnSync(
    process.execPath,
    [
      "--test",
      `--test-timeout=${TEST_TIMEOUT_MS}`,
      `--test-concurrency=${TEST_CONCURRENCY}`,
      `--test-reporter=${stdoutReporter}`,
      "--test-reporter-destination=stdout",
      "--test-reporter=tap",
      `--test-reporter-destination=${TAP_LOG}`,
      ...files,
    ],
    { stdio: "inherit", env: { ...env, KIT_AUDIT_ANCHOR_DIR: anchorDir } },
  );
} finally {
  rmSync(anchorDir, { recursive: true, force: true, maxRetries: 3 });
}
if (result.status !== 0) {
  console.error(
    `\n[kit] full TAP report written to ${TAP_LOG} - grep '^not ok' for the failing test names.`,
  );
  try {
    const tap = readFileSync(TAP_LOG, "utf-8");
    const summary = describeFailureKinds(classifyTap(tap), TEST_TIMEOUT_MS, failureReasons(tap));
    if (summary) console.error(summary);
  } catch {
    // The TAP log is a convenience; the exit status below is what counts.
  }
}
const homeProblem = homeChanged();
if (homeProblem) console.error(homeProblem);
process.exit(homeProblem ? result.status || 1 : (result.status ?? 1));
