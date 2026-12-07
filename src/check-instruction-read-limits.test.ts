/**
 * `kit check` row `instruction text past harness read limits` (kit-research
 * harness-reading-list-vs-kit): Codex stops adding AGENTS.md files once the chain from the project
 * root down reaches `project_doc_max_bytes`, so the nested file nearest the work is the one lost.
 * Claude Code reads only the start of an on-demand file over 40,000 characters.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkInstructionReadLimits } from "./check-instruction-read-limits.js";
import { checkAgentConfig } from "./check-agent-config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

const NAME = "instruction text past harness read limits";

function project(t: { after(fn: () => void): void }): string {
  const base = mkdtempSync(join(tmpdir(), "kit-read-limits-"));
  t.after(() => rmTemp(base));
  mkdirSync(join(base, "pkg"), { recursive: true });
  return base;
}

/** `n` bytes of ASCII rule text, ending in a newline. */
const text = (n: number): string =>
  "- Rule: keep the module boundary.\n".repeat(n).slice(0, n - 1) + "\n";

describe("kit check: Codex AGENTS.md chain limit", () => {
  it("warns when the AGENTS.md chain is over 32 KiB and names the nested file Codex drops", (t) => {
    const root = project(t);
    writeFileSync(join(root, "AGENTS.md"), text(42_830));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(53));
    const row = checkInstructionReadLimits(root);
    assert.equal(row.name, NAME);
    assert.equal(row.status, "warn");
    assert.equal(row.hasFindings, true);
    const files = (row.files ?? []).join("\n");
    assert.match(files, /Codex/);
    assert.match(files, /pkg\/AGENTS\.md/);
    assert.match(files, /42,883 bytes/);
    assert.match(files, /32,768/);
    assert.match(row.detail, /default/);
  });

  it("passes when the chain fits, and names the harnesses it does not cover", (t) => {
    const root = project(t);
    writeFileSync(join(root, "AGENTS.md"), text(20_000));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(10_000));
    const row = checkInstructionReadLimits(root);
    assert.equal(row.status, "pass");
    assert.match(row.detail, /Codex/);
    assert.match(row.detail, /Claude Code/);
    assert.match(row.detail, /not covered/);
    assert.match(row.detail, /Cursor/);
  });

  it("honours project_doc_max_bytes from the repo's .codex/config.toml", (t) => {
    const root = project(t);
    mkdirSync(join(root, ".codex"));
    writeFileSync(join(root, ".codex", "config.toml"), "project_doc_max_bytes = 65536\n");
    writeFileSync(join(root, "AGENTS.md"), text(42_830));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(53));
    const passed = checkInstructionReadLimits(root);
    assert.equal(passed.status, "pass");
    assert.match(passed.detail, /65,536/);
    assert.match(passed.detail, /\.codex\/config\.toml/);

    writeFileSync(join(root, ".codex", "config.toml"), "project_doc_max_bytes = 1000\n");
    writeFileSync(join(root, "AGENTS.md"), text(900));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(200));
    const warned = checkInstructionReadLimits(root);
    assert.equal(warned.status, "warn");
    assert.match((warned.files ?? []).join("\n"), /pkg\/AGENTS\.md/);
  });

  it("counts AGENTS.override.md in place of AGENTS.md in the same directory", (t) => {
    const root = project(t);
    writeFileSync(join(root, "AGENTS.md"), text(42_830));
    writeFileSync(join(root, "AGENTS.override.md"), text(100));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(53));
    assert.equal(checkInstructionReadLimits(root).status, "pass");
  });
});

describe("kit check: Claude Code read limits and wiring", () => {
  it("warns on a subdirectory CLAUDE.md over 40,000 characters", (t) => {
    const root = project(t);
    writeFileSync(join(root, "CLAUDE.md"), text(50_000));
    writeFileSync(join(root, "pkg", "CLAUDE.md"), text(41_000));
    const row = checkInstructionReadLimits(root);
    assert.equal(row.status, "warn");
    const files = (row.files ?? []).join("\n");
    assert.match(files, /Claude Code/);
    assert.match(files, /pkg\/CLAUDE\.md/);
    // The root CLAUDE.md loads at start and has no per-file character limit in the docs.
    assert.equal(row.files?.length, 1);
  });

  it("skips when the project has no AGENTS.md or CLAUDE.md", (t) => {
    const root = project(t);
    assert.equal(checkInstructionReadLimits(root).status, "skip");
  });

  it("is wired into kit check's agent rows", async (t) => {
    const root = project(t);
    const home = join(root, "home");
    mkdirSync(home);
    writeFileSync(join(root, "AGENTS.md"), text(42_830));
    writeFileSync(join(root, "pkg", "AGENTS.md"), text(53));
    const rows = await checkAgentConfig(root, home, {});
    assert.equal(rows.find((r) => r.name === NAME)?.status, "warn");
  });
});
