/**
 * An enforce block that does not fully parse fails the gate; it never turns it off.
 *
 * kit-research `anthropic-rust-migration-verification-loops-vs-kit` (E1) measured three blocks
 * that lost their rules with a green result: `path =` for `paths =` and one unterminated string
 * made `kit adr check` exit 0 beside the violating file, and an unknown rule kind next to a valid
 * rule was dropped while `adr list` said "enforced (1 rule)".
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseAdr } from "./adr.js";
import { adrListState, runAdrGate } from "./commands/adr.js";
import { collectReview } from "./commands/review.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const VALID = ["[[forbid_pattern]]", 'pattern = "FORBIDDEN_MARKER"', 'paths = "src/**/*.js"'];

const BLOCKS = {
  valid: VALID,
  typo: ["[[forbid_pattern]]", 'pattern = "FORBIDDEN_MARKER"', 'path = "src/**/*.js"'],
  syntax: ["[[forbid_pattern]]", 'pattern = "FORBIDDEN_MARKER', 'paths = "src/**/*.js"'],
  unknownKind: [...VALID, "", "[[require_cochange]]", 'paths = "src/**/*.js"'],
};

const adrText = (block: string[], status = "accepted") =>
  [
    "---",
    "id: ADR-0001",
    "title: no marker",
    `status: ${status}`,
    "---",
    "",
    "```toml kit-enforce",
    ...block,
    "```",
    "",
  ].join("\n");

function repo(
  t: { after(fn: () => void): void },
  block: string[],
  opts: { status?: string; violating?: boolean } = {},
): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-adr-block-"));
  t.after(() => rmTemp(dir));
  mkdirSync(join(dir, "docs", "adr"), { recursive: true });
  mkdirSync(join(dir, "src"));
  writeFileSync(join(dir, "docs", "adr", "0001-x.md"), adrText(block, opts.status));
  writeFileSync(join(dir, "src", "clean.js"), "export const ok = 1;\n");
  if (opts.violating !== false) writeFileSync(join(dir, "src", "e.js"), "FORBIDDEN_MARKER\n");
  return dir;
}

describe("kit adr check: an invalid kit-enforce block fails closed", () => {
  it("control: an intact block gates the violation and passes a clean repo", async (t) => {
    assert.equal((await runAdrGate(repo(t, BLOCKS.valid))).ok, false);
    assert.equal((await runAdrGate(repo(t, BLOCKS.valid, { violating: false }))).ok, true);
    assert.deepEqual(adrListState(parseAdr(adrText(BLOCKS.valid))!), {
      label: "enforced (1 rule)",
      tone: "green",
    });
  });

  it("a mistyped key (`path` for `paths`) fails, naming the ADR, line and key", async (t) => {
    const gate = await runAdrGate(repo(t, BLOCKS.typo));
    assert.equal(gate.ok, false);
    const unknown = gate.violations.find((v) => /unknown key "path"/.test(v.message));
    const missing = gate.violations.find((v) => /missing "paths"/.test(v.message));
    assert.ok(unknown && missing, JSON.stringify(gate.violations));
    assert.equal(unknown.adrId, "ADR-0001");
    assert.equal(unknown.file, join("docs", "adr", "0001-x.md"));
    assert.match(unknown.message, /ADR-0001 kit-enforce block/);
    assert.equal(unknown.line, 10, "the line of the mistyped key");
    assert.equal(missing.line, 8, "the line of the table that lacks it");
  });

  it("a TOML syntax error fails, naming the line the parser stopped on", async (t) => {
    const gate = await runAdrGate(repo(t, BLOCKS.syntax));
    assert.equal(gate.ok, false);
    const finding = gate.violations.find((v) => /kit-enforce block/.test(v.message));
    assert.ok(finding, JSON.stringify(gate.violations));
    assert.equal(finding.line, 9);
    assert.match(finding.message, /not valid TOML/);
  });

  it("an unknown rule kind beside a valid rule fails, and is not listed as enforced", async (t) => {
    const gate = await runAdrGate(repo(t, BLOCKS.unknownKind, { violating: false }));
    assert.equal(gate.ok, false);
    const finding = gate.violations.find((v) => /kit-enforce block/.test(v.message));
    assert.ok(finding, JSON.stringify(gate.violations));
    assert.equal(finding.line, 12);
    assert.match(finding.message, /unknown rule kind \[\[require_cochange\]\]/);
    const state = adrListState(parseAdr(adrText(BLOCKS.unknownKind))!);
    assert.equal(state.label, "enforce block invalid (1 problem, 1 rule enforced)");
  });
});

describe("an invalid kit-enforce block: freeze, proposed ADRs, review and the CLI", () => {
  it("is never baselined: a freeze cannot accept a broken block", async (t) => {
    const dir = repo(t, BLOCKS.typo, { violating: false });
    const { freezeAdrBaseline } = await import("./commands/adr.js");
    const { loadBaseline, saveBaseline } = await import("./baseline.js");
    const baseline = await loadBaseline(dir);
    freezeAdrBaseline(baseline, dir);
    await saveBaseline(baseline, dir);
    assert.equal((await runAdrGate(dir)).ok, false);
  });

  it("a proposed ADR still gates nothing, but adr list flags its block", async (t) => {
    const dir = repo(t, BLOCKS.typo, { status: "proposed" });
    assert.equal((await runAdrGate(dir)).ok, true);
    assert.deepEqual(adrListState(parseAdr(adrText(BLOCKS.typo, "proposed"))!), {
      label: "proposed, enforce block invalid (2 problems)",
      tone: "yellow",
    });
  });

  it("kit review's adr stage reports the block as a failure, not 'none carries one'", async (t) => {
    const report = await collectReview({ cwd: repo(t, BLOCKS.typo), stages: ["adr"] });
    const stage = report.stages.find((s) => s.stage === "adr")!;
    assert.equal(stage.ok, false);
    assert.ok(stage.findings.some((f) => f.status === "fail" && /path/.test(f.detail)));
    assert.ok(stage.findings.every((f) => !/none carries an enforce block/.test(f.detail)));
  });

  it("`kit adr check` exits non-zero", (t) => {
    const cli = join(dirname(fileURLToPath(import.meta.url)), "cli.js");
    const run = spawnSync(process.execPath, [cli, "adr", "check"], {
      cwd: repo(t, BLOCKS.syntax),
      encoding: "utf8",
      env: { ...process.env, KIT_NON_INTERACTIVE: "1", KIT_NO_UPDATE_CHECK: "1", NO_COLOR: "1" },
    });
    assert.equal(run.status, 1, run.stdout + run.stderr);
    assert.match(run.stdout, /ADR-0001/);
  });
});
