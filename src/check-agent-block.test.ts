/**
 * The `agent block liveness` row (kit-research `agents-md-ignored-relevance-vs-kit`, G1): kit's
 * managed block deleted from 2 of the 6 files `kit agent-config` wrote, and committed, still gave a
 * passing `kit check`. `deny rule liveness` notices kit's deny rules going; nothing noticed its block.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { KIT_BLOCK_BEGIN, KIT_BLOCK_END, writeAgentConfig } from "./agent-config.js";
import { checkAgentBlock } from "./check-agent-block.js";
import { checkAgentConfig } from "./check-agent-config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function project(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-block-"));
  t.after(() => rmTemp(dir));
  return dir;
}

/** The measured project: markers for six harnesses, so `kit agent-config` writes six files. */
function allMarkers(dir: string): void {
  for (const marker of [".claude", ".codex", ".cursor", ".gemini", ".augment", ".vscode"])
    mkdirSync(join(dir, marker), { recursive: true });
}

describe("agent block liveness row", () => {
  it("skips a checkout where kit agent-config never wrote its block", async (t) => {
    const dir = project(t);
    assert.equal((await checkAgentBlock(dir, null)).status, "skip");
    writeFileSync(join(dir, "CLAUDE.md"), "# House rules\n");
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "skip");
    assert.equal(r.name, "agent block liveness");
  });

  it("passes on every file kit agent-config just wrote", async (t) => {
    const dir = project(t);
    allMarkers(dir);
    const written = await writeAgentConfig(dir);
    assert.equal(written.length, 6);
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "pass", r.detail);
    assert.match(r.detail, /current in 6 of 6 rules files/);
  });

  it("warns on the measured deletion from 2 of 6 files, naming each file and the repair", async (t) => {
    const dir = project(t);
    allMarkers(dir);
    await writeAgentConfig(dir);
    writeFileSync(join(dir, "GEMINI.md"), "");
    writeFileSync(join(dir, ".cursorrules"), "# Cursor rules\n");
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "warn");
    assert.equal(r.severity, "low");
    assert.match(r.detail, /missing from \.cursorrules \(Cursor\), GEMINI\.md \(Gemini CLI\)/);
    assert.match(r.detail, /current in 4 of 6/);
    assert.deepEqual(r.files, [".cursorrules", "GEMINI.md"]);
    assert.match(r.suggestion ?? "", /kit agent-config/);
  });
});

describe("agent block liveness row: stale blocks and other targets", () => {
  it("warns on a block whose text no longer matches KIT_INSTRUCTION", async (t) => {
    const dir = project(t);
    await writeAgentConfig(dir);
    const path = join(dir, "AGENTS.md");
    const text = readFileSync(path, "utf8");
    writeFileSync(path, text.replace("- Start: `kit check`", "- Start: whenever you like"));
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "warn");
    assert.match(r.detail, /stale in AGENTS\.md \(Codex\)/);
    assert.deepEqual(r.files, ["AGENTS.md"]);
  });

  it("calls a begin marker without its end marker stale, and a file that is gone missing", async (t) => {
    const dir = project(t);
    allMarkers(dir);
    await writeAgentConfig(dir);
    const claude = join(dir, "CLAUDE.md");
    writeFileSync(claude, readFileSync(claude, "utf8").replace(KIT_BLOCK_END, ""));
    writeFileSync(join(dir, ".augment-guidelines"), `${KIT_BLOCK_END}\n${KIT_BLOCK_BEGIN}\n`);
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "warn");
    assert.match(r.detail, /stale in \.augment-guidelines \(Augment\), CLAUDE\.md \(Claude Code\)/);
  });

  it("reads Cline's rules folder at the file kit writes there", async (t) => {
    const dir = project(t);
    mkdirSync(join(dir, ".clinerules", "hooks"), { recursive: true });
    mkdirSync(join(dir, ".claude"));
    await writeAgentConfig(dir);
    assert.equal((await checkAgentBlock(dir, null)).status, "pass");
    writeFileSync(join(dir, ".clinerules", "kit.md"), "# mine now\n");
    const r = await checkAgentBlock(dir, null);
    assert.equal(r.status, "warn");
    assert.ok(r.files?.includes(join(".clinerules", "kit.md")), r.detail);
  });
});

describe("agent block liveness row: profile and wiring", () => {
  it("counts the personal-profile section kit agent-config adds as current", async (t) => {
    const dir = project(t);
    const userRules = {
      source: "~/rules.md",
      text: "Prefer small commits.",
      lineCount: 1,
      byteCount: 21,
      warnings: [],
    };
    await writeAgentConfig(dir, undefined, { userRules });
    assert.equal((await checkAgentBlock(dir, userRules)).status, "pass");
    assert.equal((await checkAgentBlock(dir, null)).status, "warn");
  });

  it("is a row of kit check's agent configuration view", async (t) => {
    const dir = project(t);
    const home = project(t);
    allMarkers(dir);
    await writeAgentConfig(dir);
    writeFileSync(join(dir, "GEMINI.md"), "");
    const rows = await checkAgentConfig(dir, home, {});
    const row = rows.find((r) => r.name === "agent block liveness");
    assert.ok(row, "kit check has no agent block liveness row");
    assert.equal(row.status, "warn");
  });
});
