/**
 * The `agent workflow owner` row (kit-research `anthropic-fde-agents-playbook-vs-kit`): an agent
 * workflow nobody answers for passed `kit check`. `[agent] owner` in `.kit.toml`, or CODEOWNERS
 * over the agent config files, names one; otherwise the row warns, low.
 */
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { checkAgentConfig } from "./check-agent-config.js";
import { checkAgentOwner, isAgentConfigFile } from "./check-agent-owner.js";
import { InvalidConfigError, loadConfig } from "./config.js";
import { rmTemp } from "./temp-cleanup.test-support.js";

function repo(t: { after: (fn: () => void) => void }, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), "kit-agent-owner-"));
  t.after(() => rmTemp(dir));
  const init = spawnSync("git", ["init", "-q"], { cwd: dir, encoding: "utf8" });
  assert.equal(init.status, 0, init.stderr);
  for (const [rel, text] of Object.entries(files)) {
    const path = join(dir, ...rel.split("/"));
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, text);
  }
  return dir;
}

const AGENT_FILES = {
  "AGENTS.md": "# rules\n",
  ".claude/settings.json": "{}\n",
  ".codex/hooks.json": "{}\n",
  ".github/hooks/pre-tool.json": "{}\n",
  "src/app.ts": "export {};\n",
};

describe("agent workflow owner row", () => {
  it("names agent harness files, not CI workflows or source", () => {
    for (const f of [
      "AGENTS.md",
      ".claude/settings.json",
      ".codex/hooks.json",
      ".github/hooks/x.json",
    ])
      assert.ok(isAgentConfigFile(f), f);
    for (const f of [".github/workflows/ci.yml", ".husky/pre-commit", "src/app.ts", "README.md"])
      assert.ok(!isAgentConfigFile(f), f);
  });

  it("warns low, naming the files, when neither [agent] owner nor CODEOWNERS holds", async (t) => {
    const dir = repo(t, AGENT_FILES);
    const r = await checkAgentOwner(dir);
    assert.equal(r.name, "agent workflow owner");
    assert.equal(r.status, "warn");
    assert.equal(r.severity, "low");
    assert.deepEqual(r.files, [
      ".claude/settings.json",
      ".codex/hooks.json",
      ".github/hooks/pre-tool.json",
      "AGENTS.md",
    ]);
    assert.match(r.suggestion ?? "", /\[agent\] owner/);
    const rows = await checkAgentConfig(dir, join(dir, ".home"), {});
    assert.ok(rows.some((row) => row.name === "agent workflow owner" && row.status === "warn"));
  });

  it("passes when [agent] owner is set in .kit.toml", async (t) => {
    const dir = repo(t, { ...AGENT_FILES, ".kit.toml": '[agent]\nowner = "@acme/platform"\n' });
    const r = await checkAgentOwner(dir);
    assert.equal(r.status, "pass");
    assert.match(r.detail, /@acme\/platform/);
  });

  it("passes when CODEOWNERS covers every agent config file, and names the rest when not", async (t) => {
    const full = "/.claude/ @a\n/.codex/ @a\n/.github/hooks/ @a\nAGENTS.md @a\n";
    const covered = repo(t, { ...AGENT_FILES, ".github/CODEOWNERS": full });
    assert.equal((await checkAgentOwner(covered)).status, "pass");
    const partial = repo(t, { ...AGENT_FILES, ".github/CODEOWNERS": "/.claude/ @a\n" });
    const r = await checkAgentOwner(partial);
    assert.equal(r.status, "warn");
    assert.deepEqual(r.files, [".codex/hooks.json", ".github/hooks/pre-tool.json", "AGENTS.md"]);
  });

  it("skips a checkout with no agent config files", async (t) => {
    const dir = repo(t, { "src/app.ts": "export {};\n" });
    assert.equal((await checkAgentOwner(dir)).status, "skip");
  });

  it("validates [agent] owner with the config schema", async (t) => {
    const dir = repo(t, { ".kit.toml": "[agent]\nowner = 42\n" });
    await assert.rejects(loadConfig(join(dir, ".kit.toml")), InvalidConfigError);
    writeFileSync(join(dir, ".kit.toml"), '[agent]\nowner = "  "\n');
    await assert.rejects(loadConfig(join(dir, ".kit.toml")), InvalidConfigError);
    writeFileSync(join(dir, ".kit.toml"), '[agent]\nowner = "Dana (platform)"\n');
    assert.equal((await loadConfig(join(dir, ".kit.toml"))).agent?.owner, "Dana (platform)");
  });
});
