import { describe, it, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { applyRecommendedHardening } from "./recommended.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

describe("applyRecommendedHardening", () => {
  let tmp: string;
  const prev = process.env.KIT_CLAUDE_SETTINGS;
  const prevCodex = process.env.KIT_CODEX_HOOKS;
  const prevClaudeMarker = process.env.KIT_MEMORY_HOOK_MARKER;
  const prevCodexMarker = process.env.KIT_CODEX_MEMORY_HOOK_MARKER;
  // applyRecommendedHardening refreshes ~/.kit/bin/kit; with the real HOME it pointed the
  // developer's wrapper at this test file. The suite gets its own home.
  const prevHome = { HOME: process.env.HOME, USERPROFILE: process.env.USERPROFILE };

  before(() => {
    tmp = mkdtempSync(join(tmpdir(), "kit-recommended-"));
    process.env.HOME = join(tmp, "home");
    process.env.USERPROFILE = join(tmp, "home");
  });
  beforeEach(() => {
    process.env.KIT_CLAUDE_SETTINGS = join(
      tmp,
      `claude-${Math.random().toString(36).slice(2)}.json`,
    );
    process.env.KIT_CODEX_HOOKS = join(tmp, `codex-${Math.random().toString(36).slice(2)}.json`);
    process.env.KIT_MEMORY_HOOK_MARKER = join(tmp, "claude-marker");
    process.env.KIT_CODEX_MEMORY_HOOK_MARKER = join(tmp, "codex-marker");
  });
  after(() => {
    if (prev === undefined) delete process.env.KIT_CLAUDE_SETTINGS;
    else process.env.KIT_CLAUDE_SETTINGS = prev;
    if (prevCodex === undefined) delete process.env.KIT_CODEX_HOOKS;
    else process.env.KIT_CODEX_HOOKS = prevCodex;
    if (prevClaudeMarker === undefined) delete process.env.KIT_MEMORY_HOOK_MARKER;
    else process.env.KIT_MEMORY_HOOK_MARKER = prevClaudeMarker;
    if (prevCodexMarker === undefined) delete process.env.KIT_CODEX_MEMORY_HOOK_MARKER;
    else process.env.KIT_CODEX_MEMORY_HOOK_MARKER = prevCodexMarker;
    for (const [k, v] of Object.entries(prevHome)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    rmTemp(tmp);
  });

  function gitDir(): string {
    return mkdtempSync(join(tmp, "git-")) + "/.git";
  }

  it("wires memory hooks + a pre-commit secret-scan + triage gates, and a pre-push when context is declared", async () => {
    const g = gitDir();
    const r = await applyRecommendedHardening({ context: { git: { email: "x@y.z" } } }, g);

    // Claude keeps three hooks; Codex keeps silent lifecycle hooks only.
    assert.equal(r.memory.claude.added.length, 3);
    assert.equal(r.memory.codex.added.length, 2);

    // pre-commit secret-scan + triage gates (deps + skills).
    const pc = readFileSync(join(g, "hooks", "pre-commit"), "utf-8");
    assert.ok(pc.includes("security scan-staged"), "pre-commit runs security scan-staged");
    assert.ok(pc.includes("triage check-deps"), "pre-commit runs the dep triage gate");
    assert.ok(pc.includes("triage check-skills"), "pre-commit runs the skill triage gate");
    assert.ok(pc.includes("adr check"), "pre-commit runs the ADR gate");

    // pre-push context-check gate (context was declared).
    assert.ok(existsSync(join(g, "hooks", "pre-push")), "pre-push installed when context declared");
    const pp = readFileSync(join(g, "hooks", "pre-push"), "utf-8");
    assert.ok(pp.includes("context check"), "pre-push runs context check");
  });

  it("omits the pre-push context-check gate when no context is declared", async () => {
    const g = gitDir();
    const r = await applyRecommendedHardening({}, g);
    assert.ok(
      r.hooks.some((h) => h.hookName === "pre-commit"),
      "still installs pre-commit",
    );
    assert.equal(existsSync(join(g, "hooks", "pre-push")), false, "no pre-push without context");
  });
});
