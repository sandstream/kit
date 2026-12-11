import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { buildGenieFixture, buildScopeFixture } from "../scope-fixture.test-support.js";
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
