import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  buildDefensiveFixFixture,
  buildGenieFixture,
  buildScopeFixture,
  commit,
  git,
  grow,
  initRepo,
} from "../scope-fixture.test-support.js";
import { rmTemp } from "../temp-cleanup.test-support.js";

const CLI_PATH = resolve(dirname(fileURLToPath(import.meta.url)), "..", "cli.js");

function kit(cwd: string, ...args: string[]): { exitCode: number; out: string } {
  const r = spawnSync(process.execPath, [CLI_PATH, "scope", ...args], {
    cwd,
    encoding: "utf-8",
    env: { ...process.env, KIT_HIDE_HOOK_SKIP_BANNER: "1", KIT_NON_INTERACTIVE: "1" },
    timeout: 120_000,
  });
  return { exitCode: r.status ?? 1, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}

describe("kit scope", () => {
  let dir = "";
  const toml = () => join(dir, ".kit.toml");
  before(() => {
    dir = buildScopeFixture().dir;
  });
  after(() => rmTemp(dir));

  it("reports the three numbers and exits 0 when no threshold is set", () => {
    rmSync(toml(), { force: true });
    const { exitCode, out } = kit(dir);
    assert.equal(exitCode, 0, out);
    assert.match(out, /Growth: +10\.9× +\(5,228 lines changed; 480 at the start commit\)/);
    assert.match(out, /Spread: +36 file\(s\) outside the start commit's 3/);
    assert.match(out, /Test : prod: 3,234 : 1,994 lines added \(tests 62%\)/);
    assert.match(out, /existing production files \(20\)/);
    assert.match(out, /Behind main: 0 commits +\(on main, not in this branch/);
    assert.match(out, /report only/);
  });

  it("exits non-zero over a [review] threshold, names each, and asks for a person", () => {
    writeFileSync(toml(), "[review]\nmax_growth = 2.0\nmax_new_files = 40\nmax_test_share = 0.5\n");
    const { exitCode, out } = kit(dir);
    assert.equal(exitCode, 1, out);
    assert.match(out, /max_growth: growth 10\.9× > 2/);
    assert.match(out, /max_test_share: test share of lines added 62% > 50%/);
    assert.doesNotMatch(out, /max_new_files:/);
    assert.match(out, /A person should look at this branch/);
    assert.doesNotMatch(out, /scope creep/i);
  });

  it("--json carries the report, the thresholds and what was exceeded", () => {
    writeFileSync(toml(), "[review]\nmax_new_files = 10\n");
    const { exitCode, out } = kit(dir, "--json", "--base", "main");
    assert.equal(exitCode, 1, out);
    const report = JSON.parse(out);
    assert.equal(report.changedLines, 5228);
    assert.deepEqual(report.behind, { ref: "main", commits: 0 });
    assert.deepEqual(report.thresholds, { max_new_files: 10 });
    assert.deepEqual(report.exceeded, [{ key: "max_new_files", value: 36, max: 10 }]);
  });

  it("refuses an invalid threshold and a --start off the branch", () => {
    writeFileSync(toml(), "[review]\nmax_test_share = 1.5\n");
    const invalid = kit(dir);
    assert.equal(invalid.exitCode, 1);
    assert.match(invalid.out, /Could not read or validate project configuration/);
    rmSync(toml(), { force: true });
    const { exitCode, out } = kit(dir, "--start", "main");
    assert.equal(exitCode, 1);
    assert.match(out, /--start main is not a commit between the base/);
  });
});

describe("kit scope: a network call replaced by a random pick", () => {
  let dir = "";
  before(() => {
    dir = buildGenieFixture().dir;
  });
  after(() => rmTemp(dir));

  it("reports it with the round-trip mark and exits 0 with no threshold", () => {
    const { exitCode, out } = kit(dir, "--base", "main");
    assert.equal(exitCode, 0, out);
    assert.match(out, /Growth: +1\.0×/);
    assert.match(
      out,
      /network call replaced by a random pick in src\/quotes\.ts — a person should check this is not a stub \(re-added after removal: 2 blocks, 12 lines, in [0-9a-f]{7}\)/,
    );
    assert.match(out, /Round trips: 2 blocks \(12 lines\) in 1 file/);
  });

  it("exits non-zero with [review] flag_faked_calls = true; --json carries the notes", () => {
    writeFileSync(join(dir, ".kit.toml"), "[review]\nflag_faked_calls = true\n");
    const { exitCode, out } = kit(dir, "--json", "--base", "main");
    assert.equal(exitCode, 1, out);
    const report = JSON.parse(out);
    assert.deepEqual(report.exceeded, [{ key: "flag_faked_calls", value: 1, max: 0 }]);
    assert.equal(report.fakedCalls[0].path, "src/quotes.ts");
    assert.ok(report.notes.some((note: string) => /mock servers/.test(note)));
    writeFileSync(join(dir, ".kit.toml"), '[review]\nflag_faked_calls = "yes"\n');
    assert.match(kit(dir).out, /Could not read or validate project configuration/);
  });
});

// kit-research review-loop-scope-creep-vs-kit, follow-up 2026-12-14, Innovation: a branch that
// answers a red check by switching it off. Shape only: strict off, a duplication limit raised.
describe("kit scope: a branch that loosens a check setting", () => {
  let dir = "";
  before(() => {
    dir = initRepo("kit-scope-loosen-", { "src/a.ts": 3 });
    git(dir, "checkout", "-q", "main");
    writeFileSync(join(dir, "tsconfig.json"), '{ "compilerOptions": { "strict": true } }\n');
    writeFileSync(join(dir, ".kit.toml"), "[standards.general]\nmax_duplication_pct = 5\n");
    commit(dir, "strict main");
    git(dir, "checkout", "-q", "-B", "feature");
    grow(dir, "src/feature.ts", 4, "f");
    commit(dir, "feature");
    writeFileSync(join(dir, "tsconfig.json"), '{ "compilerOptions": { "strict": false } }\n');
    writeFileSync(join(dir, ".kit.toml"), "[standards.general]\nmax_duplication_pct = 15\n");
    commit(dir, "loosen");
  });
  after(() => rmTemp(dir));

  it("names each loosened setting and stays report-only without flag_loosened", () => {
    const { exitCode, out } = kit(dir, "--base", "main");
    assert.equal(exitCode, 0, out);
    assert.match(out, /Loosened\? +tsconfig\.json: strict true → false/);
    assert.match(out, /Loosened\? +\.kit\.toml: standards\.general\.max_duplication_pct 5 → 15/);
  });

  it("exits 1 with [review] flag_loosened = true", () => {
    writeFileSync(
      join(dir, ".kit.toml"),
      "[standards.general]\nmax_duplication_pct = 15\n[review]\nflag_loosened = true\n",
    );
    const { exitCode, out } = kit(dir, "--base", "main");
    assert.equal(exitCode, 1, out);
    assert.match(
      out,
      /flag_loosened: check settings loosened 4 setting\(s\), flag_loosened = true/,
    );
  });
});

// The form the `scope-budget` pre-push hook and the CI templates run, on the shape of the
// follow-up's P1 example: a 17-line change and one ~100-line defensive "fix" round.
describe("kit scope --budget", () => {
  let dir = "";
  const toml = () => join(dir, ".kit.toml");
  before(() => {
    dir = buildDefensiveFixFixture().dir;
  });
  after(() => rmTemp(dir));

  it("passes with one line and does not measure when no [review] threshold is set", () => {
    rmSync(toml(), { force: true });
    const { exitCode, out } = kit(dir, "--budget");
    assert.equal(exitCode, 0, out);
    assert.match(out, /kit scope --budget: no \[review\] threshold set in \.kit\.toml/);
    assert.equal(out.trim().split("\n").length, 1, out);
    // max_behind is the review gate's number, not one scope holds a branch to.
    writeFileSync(toml(), "[review]\nmax_behind = 5\n");
    assert.equal(kit(dir, "--budget").exitCode, 0);
  });

  it("exits 1 on the 7.3× one-round fix with max_growth = 2.0, naming it", () => {
    writeFileSync(toml(), "[review]\nmax_growth = 2.0\n");
    const { exitCode, out } = kit(dir, "--budget");
    assert.equal(exitCode, 1, out);
    assert.match(out, /Growth: +7\.3× +\(124 lines changed; 17 at the start commit\)/);
    assert.match(out, /Spread: +3 file\(s\) outside the start commit's 2/);
    assert.match(out, /max_growth: growth 7\.3× > 2/);
  });

  it("passes with one line on a branch with no commit of its own, and still refuses a bad config", () => {
    writeFileSync(toml(), "[review]\nmax_growth = 2.0\n");
    git(dir, "checkout", "-q", "main");
    try {
      const { exitCode, out } = kit(dir, "--budget");
      assert.equal(exitCode, 0, out);
      assert.match(out, /no commit on this branch after the base .*: nothing to measure, passing/);
      assert.equal(kit(dir).exitCode, 1, "without --budget the same state is an error");
      writeFileSync(toml(), "[review]\nmax_growth = -1\n");
      assert.equal(kit(dir, "--budget").exitCode, 1);
    } finally {
      git(dir, "checkout", "-q", "feature");
    }
  });
});
